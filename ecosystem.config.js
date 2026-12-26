// PM2 Ecosystem Config — BR OTP Backend
// Usage: pm2 start ecosystem.config.js --env production
//
// NOTE 1: instances is pinned to 1 (fork mode), not cluster/'max'. server.js keeps
// its SSE subscriber list (sseClients) in an in-memory Map with no cross-process
// pub/sub. In cluster mode a browser's SSE connection lands on one worker while
// an incoming OTP POST can land on a different one, so real-time OTP/halt/payment
// pushes would randomly never reach the browser. Don't raise `instances` unless
// the SSE fan-out is moved to something shared (e.g. Redis pub/sub) first.
// Same constraint now also applies to the WebSocket layer (wsClients,
// yardSyncState) added for GK_Login_AutoFill/GK_Counter support.
//
// NOTE 2: this file loads dotenv itself. PM2 takes whatever is in env_production
// and sets it directly as the child process's environment -- it does NOT read
// .env for you. If SESSION_SECRET/AES_KEY/DB_PASSWORD were hardcoded here as
// empty strings (as placeholders often are), PM2 would inject those empty
// strings and silently shadow the real values in .env, even though server.js
// itself loads dotenv. Loading dotenv here too, and reading process.env when
// building env_production, avoids that.
require('dotenv').config();

module.exports = {
  apps: [
    {
      name:         'br-otp',
      script:       './server.js',
      instances:    1,
      exec_mode:    'fork',
      watch:        false,
      max_memory_restart: '400M',

      env_production: {
        NODE_ENV:        'production',
        PORT:            process.env.PORT || 3000,
        DB_HOST:         process.env.DB_HOST || '127.0.0.1',
        DB_PORT:         process.env.DB_PORT || 3306,
        DB_USER:         process.env.DB_USER || 'br_app',
        DB_PASSWORD:     process.env.DB_PASSWORD || '',
        DB_NAME:         process.env.DB_NAME || 'br_otp_dashboard',
        SESSION_SECRET:  process.env.SESSION_SECRET || '',
        AES_KEY:         process.env.AES_KEY || '',
      },

      env_development: {
        NODE_ENV: 'development',
        PORT:     process.env.PORT || 3000,
      },

      log_file:    '/var/log/br-otp/combined.log',
      error_file:  '/var/log/br-otp/error.log',
      merge_logs:  true,
      time:        true,

      autorestart:   true,
      restart_delay: 2000,

      kill_timeout:  5000,
      listen_timeout: 10000,
    },
  ],
};
