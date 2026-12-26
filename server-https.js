const https = require('https');
const fs = require('fs');
const path = require('path');

// Load the main app
const app = require('./server');

const certPath = path.join(__dirname, 'b1.brotp.in+3.pem');
const keyPath = path.join(__dirname, 'b1.brotp.in+3-key.pem');

const options = {
  key: fs.readFileSync(keyPath),
  cert: fs.readFileSync(certPath)
};

const PORT = process.env.HTTPS_PORT || 3443;

https.createServer(options, app).listen(PORT, () => {
  console.log(`🔒 HTTPS Server running on https://b1.brotp.in:${PORT}`);
  console.log(`🔒 Also accessible at https://localhost:${PORT}`);
});