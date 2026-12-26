#!/bin/bash
# =============================================================================
# BR OTP Dashboard — One-Command EC2 Installer
# Run as: bash install.sh
# Target: Ubuntu 22.04/24.04 on AWS EC2 (via EC2 Instance Connect terminal)
# =============================================================================
set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
RUN_USER="$(id -un)"
RUN_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)"
info()  { echo -e "${GREEN}[OK]${NC} $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
error() { echo -e "${RED}[X]${NC} $1"; exit 1; }

APP_DIR="/opt/br-otp"
DOMAIN="${1:-}"   # optional: bash install.sh yourdomain.com

echo ""
echo "=========================================="
echo "   BR OTP Dashboard — EC2 Installer"
echo "=========================================="
echo ""

# ── 1. System update + base packages ────────────────────────────────────────
info "Updating system packages..."
sudo apt-get update -y
sudo apt-get install -y curl gnupg2 ca-certificates lsb-release software-properties-common ufw

# ── 2. Node.js 20 LTS ────────────────────────────────────────────────────────
if ! command -v node >/dev/null 2>&1 || [ "$(node -e 'console.log(parseInt(process.version.slice(1)))')" -lt 18 ]; then
  info "Installing Node.js 20 LTS..."
  curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
  sudo apt-get install -y nodejs
fi
info "Node.js $(node --version)"

# ── 3. MySQL Server ──────────────────────────────────────────────────────────
if ! command -v mysql >/dev/null 2>&1; then
  info "Installing MySQL Server..."
  sudo apt-get install -y mysql-server
  sudo systemctl enable mysql
  sudo systemctl start mysql
fi
info "MySQL installed"

# ── 4. Generate secrets ───────────────────────────────────────────────────────
DB_PASS=$(node -e "console.log(require('crypto').randomBytes(18).toString('base64').replace(/[^a-zA-Z0-9]/g,'').slice(0,20))")
SESSION_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
AES_KEY=$(node -e "console.log(require('crypto').randomBytes(16).toString('hex'))")

# ── 5. Create database + app user ─────────────────────────────────────────────
info "Creating MySQL database and user..."
sudo mysql <<EOSQL
CREATE DATABASE IF NOT EXISTS br_otp_dashboard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'br_app'@'localhost' IDENTIFIED BY '${DB_PASS}';
CREATE USER IF NOT EXISTS 'br_app'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
ALTER USER 'br_app'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER 'br_app'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON br_otp_dashboard.* TO 'br_app'@'localhost';
GRANT ALL PRIVILEGES ON br_otp_dashboard.* TO 'br_app'@'127.0.0.1';
FLUSH PRIVILEGES;
EOSQL
info "Database 'br_otp_dashboard' ready"

# ── 6. Copy app files to /opt/br-otp ──────────────────────────────────────────
info "Deploying app to ${APP_DIR}..."
sudo mkdir -p "$APP_DIR"
sudo cp -r ./* "$APP_DIR"/
sudo chown -R "$RUN_USER":"$RUN_USER" "$APP_DIR"
cd "$APP_DIR"

# ── 7. Import schema ──────────────────────────────────────────────────────────
info "Importing database schema..."
mysql -u br_app -p"${DB_PASS}" br_otp_dashboard < db/schema.sql
mysql -u br_app -p"${DB_PASS}" br_otp_dashboard < db/schema_extras.sql
# v3/v4 add tables/columns the current dashboard.html and server.js require
# (PC Control, Null Login, Bulk-Add, Login-Click timers, Random-order status,
# Stockyard-leftover cache). Needed on every install, not just upgrades —
# schema.sql/schema_extras.sql alone do not include these.
mysql -u br_app -p"${DB_PASS}" br_otp_dashboard < db/schema_migration_v3.sql
mysql -u br_app -p"${DB_PASS}" br_otp_dashboard < db/schema_migration_v4.sql
info "Schema imported"

# ── 8. Write .env ─────────────────────────────────────────────────────────────
cat > .env <<EOF
NODE_ENV=production
PORT=3000
DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=br_app
DB_PASSWORD=${DB_PASS}
DB_NAME=br_otp_dashboard
SESSION_SECRET=${SESSION_SECRET}
AES_KEY=${AES_KEY}
EOF
info ".env written"

# ── 9. npm install ────────────────────────────────────────────────────────────
info "Installing npm dependencies..."
npm install --omit=dev

# ── 10. Create download folders for the File Manager (Scripts/APKs) ──────────
sudo mkdir -p "$APP_DIR/downloads/scripts" "$APP_DIR/downloads/apks"
sudo chown -R "$RUN_USER":"$RUN_USER" "$APP_DIR/downloads"
info "File Manager storage folders ready at ${APP_DIR}/downloads/{scripts,apks}"
warn "Upload script/APK files there, then register them in Admin Panel > Scripts / APKs"
warn "using the exact path, e.g. ${APP_DIR}/downloads/scripts/YourFile.user.js"

# ── 11. Create default admin user ─────────────────────────────────────────────
info "Creating default admin account..."
ADMIN_HASH=$(node -e "console.log(require('bcryptjs').hashSync('Admin@123', 12))")
mysql -u br_app -p"${DB_PASS}" br_otp_dashboard <<EOSQL
INSERT INTO users (token, username, password_hash, owner_name, role, is_active)
VALUES ('admin-token-$(node -e "console.log(require('crypto').randomBytes(8).toString('hex'))")', 'admin', '${ADMIN_HASH}', 'Administrator', 'admin', 1)
ON DUPLICATE KEY UPDATE username=username;
EOSQL
info "Admin login -> username: admin / password: Admin@123  (CHANGE THIS after first login!)"

# ── 12. Log directory ─────────────────────────────────────────────────────────
sudo mkdir -p /var/log/br-otp
sudo chown "$RUN_USER":"$RUN_USER" /var/log/br-otp

# ── 13. PM2 process manager ───────────────────────────────────────────────────
info "Installing PM2..."
sudo npm install -g pm2
pm2 start ecosystem.config.js --env production
pm2 save
STARTUP_CMD=$(pm2 startup systemd -u "$RUN_USER" --hp "$RUN_HOME" | tail -1)
eval "$STARTUP_CMD" || true
info "PM2 running BR OTP backend on port 3000"

# ── 14. Firewall ───────────────────────────────────────────────────────────────
info "Configuring firewall..."
sudo ufw allow OpenSSH || true
sudo ufw allow 'Nginx Full' || true
sudo ufw --force enable || true

# ── 15. Nginx ──────────────────────────────────────────────────────────────────
info "Installing Nginx..."
sudo apt-get install -y nginx

if [ -n "$DOMAIN" ]; then
  info "Configuring Nginx for domain: $DOMAIN"
  sed "s/yourdomain.com/$DOMAIN/g" nginx.conf | sudo tee /etc/nginx/sites-available/br-otp.conf > /dev/null
else
  warn "No domain given — using server IP only, HTTP on port 80, no SSL block."
  cat <<'EONGINX' | sudo tee /etc/nginx/sites-available/br-otp.conf > /dev/null
server {
    listen 80 default_server;
    server_name _;
    client_max_body_size 12m;

    location ~ ^/(api/user/dashboard-stream|handoff/stream|api/sse) {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        chunked_transfer_encoding on;
    }

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
EONGINX
fi

sudo rm -f /etc/nginx/sites-enabled/default
sudo ln -sf /etc/nginx/sites-available/br-otp.conf /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
info "Nginx configured and reloaded"

if [ -n "$DOMAIN" ]; then
  info "Attempting SSL cert via Certbot for $DOMAIN..."
  sudo apt-get install -y certbot python3-certbot-nginx
  sudo certbot --nginx -d "$DOMAIN" --agree-tos -m "admin@$DOMAIN" --non-interactive --redirect || \
    warn "Certbot failed — make sure the domain's DNS A-record points to this EC2 instance's public IP, then run: sudo certbot --nginx -d $DOMAIN"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
PUBLIC_IP=$(curl -s -m 3 http://169.254.169.254/latest/meta-data/public-ipv4 || echo "YOUR_EC2_PUBLIC_IP")
echo ""
echo "=========================================="
info "BR OTP Dashboard install complete!"
echo ""
if [ -n "$DOMAIN" ]; then
  echo "  URL:            https://$DOMAIN"
else
  echo "  URL:            http://$PUBLIC_IP"
  warn "Open this in your browser. Add a domain + SSL later with: bash install.sh yourdomain.com"
fi
echo "  Admin login:    admin / Admin@123   <-- CHANGE THIS NOW"
echo "  App directory:  $APP_DIR"
echo "  DB password:    saved in $APP_DIR/.env (DB_PASSWORD)"
echo ""
echo "  Useful commands:"
echo "    pm2 status              # check server status"
echo "    pm2 logs br-otp         # view live logs"
echo "    pm2 restart br-otp      # restart after code changes"
echo "    sudo nginx -t           # test nginx config"
echo "=========================================="
echo ""
