// server.js
const express = require('express');
const tls = require('tls');
const cors = require('cors');
const { URL } = require('url');
const forge = require('node-forge');

const app = express();
const PORT = process.env.PORT || 5000;



// Middleware
app.use(cors());
app.use(express.json());

// helper: map OID -> algorithm name (reverse lookup of forge.pki.oids)
function oidToAlgorithmName(oid) {
  for (const name in forge.pki.oids) {
    if (forge.pki.oids[name] === oid) return name;
  }
  return oid; // fallback to OID string if no friendly name found
}

// Extract signature algorithm from raw cert Buffer using node-forge
function getSignatureAlgorithmFromRaw(rawBuffer) {
  try {
    // rawBuffer is a Node Buffer -> convert to binary string for forge
    const binary = rawBuffer.toString('binary');
    const asn1Obj = forge.asn1.fromDer(binary);
    const cert = forge.pki.certificateFromAsn1(asn1Obj);
    // cert.signatureOid contains the OID of the signature algorithm
    const oid = cert.signatureOid;
    if (!oid) return 'Unknown';
    const algoName = oidToAlgorithmName(oid);
    return algoName || oid || 'Unknown';
  } catch (e) {
    // parsing failed
    return 'Unknown';
  }
}

// SSL Certificate Scanner Class
class SSLCertificateScanner {
  constructor() {
    this.weakSignatureAlgorithms = [
      'md5WithRSAEncryption',
      'sha1WithRSAEncryption',
      'md2WithRSAEncryption',
      'md4WithRSAEncryption'
    ];
    this.minimumKeySize = 2048;
  }

  async scanCertificate(hostname, port = 443) {
    return new Promise((resolve, reject) => {
      const socket = tls.connect(port, hostname, {
        rejectUnauthorized: false,
        servername: hostname
      });

      socket.on('secureConnect', () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();

          // analyze
          const result = this.analyzeCertificate(cert, protocol, cipher, hostname);
          socket.destroy();
          resolve(result);
        } catch (error) {
          socket.destroy();
          reject(error);
        }
      });

      socket.on('error', (error) => {
        reject(new Error(`Connection failed: ${error.message}`));
      });

      socket.setTimeout(10000, () => {
        socket.destroy();
        reject(new Error('Connection timeout'));
      });
    });
  }

  analyzeCertificate(cert, protocol, cipher, hostname) {
    // Obtain signature algorithm robustly
    // Check common fields first, then fallback to parsing raw
    let signatureAlgorithm = 'Unknown';
    if (cert.sigalg) signatureAlgorithm = cert.sigalg;
    else if (cert.signatureAlgorithm) signatureAlgorithm = cert.signatureAlgorithm;
    else if (cert.raw) {
      // cert.raw is a Buffer (Node) — parse it
      try {
        signatureAlgorithm = getSignatureAlgorithmFromRaw(cert.raw);
      } catch (e) {
        signatureAlgorithm = 'Unknown';
      }
    }

    const analysis = {
      hostname,
      certificate: {
        subject: cert.subject,
        issuer: cert.issuer,
        validFrom: cert.valid_from,
        validTo: cert.valid_to,
        fingerprint: cert.fingerprint,
        fingerprint256: cert.fingerprint256,
        serialNumber: cert.serialNumber,
        signatureAlgorithm
      },
      connection: {
        protocol,
        cipher: cipher && cipher.name ? cipher.name : (cipher || 'Unknown'),
        cipherVersion: cipher && cipher.version ? cipher.version : ''
      },
      security: {}, // will be filled by assessSecurity
      recommendations: []
    };

    analysis.security = this.assessSecurity(cert, analysis.certificate.signatureAlgorithm);
    analysis.recommendations = this.generateRecommendations(analysis);
    return analysis;
  }

  assessSecurity(cert, signatureAlgorithm) {
    const now = new Date();
    const validTo = new Date(cert.valid_to);
    const validFrom = new Date(cert.valid_from);
    const daysUntilExpiry = Math.ceil((validTo - now) / (1000 * 60 * 60 * 24));
    const totalValidityDays = Math.ceil((validTo - validFrom) / (1000 * 60 * 60 * 24));

    const security = {
      isExpired: now > validTo,
      daysUntilExpiry,
      totalValidityDays,
      isWeakSignature: this.weakSignatureAlgorithms.includes(signatureAlgorithm),
      signatureAlgorithm,
      keySize: this.extractKeySize(cert),
      isWeakKey: false,
      selfSigned: (cert.issuer && cert.subject && cert.issuer.CN === cert.subject.CN)
    };

    // Check key strength
    if (security.keySize && security.keySize < this.minimumKeySize) {
      security.isWeakKey = true;
    }

    // Apply scoring and classification
    const { score, riskLevel, riskColor } = this.calculateRiskScore(security);
    security.riskScore = score;
    security.riskLevel = riskLevel;
    security.riskColor = riskColor;

    return security;
  }

  extractKeySize(cert) {
    // Try to read common fields. cert.pubkey may vary; handle safely.
    try {
      if (cert.pubkey && cert.pubkey.asymmetricKeySize) {
        // some Node builds provide asymmetricKeySize as number of bytes or words;
        // original code used *8 to convert to bits; we'll guard-check.
        const maybeBits = cert.pubkey.asymmetricKeySize * 8;
        return Number.isFinite(maybeBits) ? maybeBits : null;
      }
      // If cert.raw exists, optionally we could parse public key with node-forge to derive size
      if (cert.raw) {
        // parse and extract publicKey.n.bitLength (for RSA) — optional heavy step
        try {
          const binary = cert.raw.toString('binary');
          const asn1Obj = forge.asn1.fromDer(binary);
          const pkiCert = forge.pki.certificateFromAsn1(asn1Obj);
          const pubKey = pkiCert.publicKey;
          if (pubKey && pubKey.n) {
            const bitLength = pubKey.n.bitLength();
            return bitLength;
          }
        } catch (e) {
          // ignore parse errors and return null
        }
      }
    } catch (e) {
      // ignore and return null
    }
    return null;
  }

  calculateRiskScore(security) {
    let score = 100;

    if (security.isExpired) score -= 100;
    else if (security.daysUntilExpiry <= 7) score -= 50;
    else if (security.daysUntilExpiry <= 30) score -= 25;

    if (security.isWeakSignature) score -= 40;
    if (security.isWeakKey) score -= 30;
    if (security.selfSigned) score -= 25;

    score = Math.max(0, Math.round(score));

    // Classification rules you requested:
    let riskLevel, riskColor;
    if (security.daysUntilExpiry <= 15 || score < 15) {
      riskLevel = "CRITICAL"; riskColor = "red";
    } else if (security.daysUntilExpiry > 15 && security.daysUntilExpiry <= 35) {
      riskLevel = "RISK"; riskColor = "orange";
    } else if (security.daysUntilExpiry > 35 && security.daysUntilExpiry <= 75) {
      riskLevel = "MODERATE"; riskColor = "yellow";
    } else {
      riskLevel = "LOW"; riskColor = "green";
    }

    return { score, riskLevel, riskColor };
  }

  generateRecommendations(analysis) {
    const recommendations = [];
    const security = analysis.security;

    if (security.isExpired) {
      recommendations.push({
        type: 'CRITICAL',
        message: 'Certificate has expired and needs immediate renewal',
        action: 'Renew SSL certificate immediately'
      });
    } else if (security.daysUntilExpiry <= 7) {
      recommendations.push({
        type: 'URGENT',
        message: `Certificate expires in ${security.daysUntilExpiry} days`,
        action: 'Renew SSL certificate as soon as possible'
      });
    } else if (security.daysUntilExpiry <= 30) {
      recommendations.push({
        type: 'WARNING',
        message: `Certificate expires in ${security.daysUntilExpiry} days`,
        action: 'Plan certificate renewal within the next week'
      });
    }

    if (security.isWeakSignature) {
      recommendations.push({
        type: 'HIGH',
        message: `Weak signature algorithm detected: ${security.signatureAlgorithm}`,
        action: 'Upgrade to SHA-256 or higher signature algorithm'
      });
    }

    if (security.isWeakKey) {
      recommendations.push({
        type: 'HIGH',
        message: `Weak key size detected: ${security.keySize} bits`,
        action: `Upgrade to at least ${this.minimumKeySize} bit RSA key or use ECDSA`
      });
    }

    if (security.selfSigned) {
      recommendations.push({
        type: 'MEDIUM',
        message: 'Self-signed certificate detected',
        action: 'Consider using a certificate from a trusted Certificate Authority'
      });
    }

    if (recommendations.length === 0) {
      recommendations.push({
        type: 'SUCCESS',
        message: 'Certificate appears to be secure',
        action: 'Continue monitoring certificate expiration dates'
      });
    }

    return recommendations;
  }

  async scanMultipleSites(sites) {
    const results = [];
    for (const site of sites) {
      try {
        const url = new URL(site.startsWith('http') ? site : `https://${site}`);
        const result = await this.scanCertificate(url.hostname, url.port || 443);
        results.push(result);
      } catch (error) {
        results.push({
          hostname: site,
          error: error.message,
          security: { riskLevel: 'UNKNOWN', riskScore: 0, riskColor: 'grey' }
        });
      }
    }
    return results;
  }
}

const scanner = new SSLCertificateScanner();

// Routes
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', message: 'SSL Certificate Scanner API is running' });
});

// Single Scan
app.post('/api/scan', async (req, res) => {
  try {
    const { hostname } = req.body;
    if (!hostname) {
      return res.status(400).json({ error: 'Hostname is required' });
    }
    const result = await scanner.scanCertificate(hostname);
    res.json({ success: true, data: result });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Multiple Scan (for textarea and CSV)
app.post('/api/scan-multiple', async (req, res) => {
  try {
    const { sites } = req.body;
    if (!sites || !Array.isArray(sites) || sites.length === 0) {
      return res.status(400).json({ error: 'Sites array is required' });
    }
    if (sites.length > 10) {
      return res.status(400).json({ error: 'Maximum 10 sites allowed per request' });
    }
    const results = await scanner.scanMultipleSites(sites);
    res.json({ success: true, data: results });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ success: false, error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`SSL Certificate Scanner API running on port ${PORT}`);
});

module.exports = app;
