'use strict';
const { createApp } = require('./app');

const port = +(process.env.PORT || 3000);
if (!process.env.JWT_SECRET)
  console.warn('[warn] JWT_SECRET not set — using demo-only default. Set a long random secret in production.');

const { server } = createApp();
server.listen(port, () => console.log(`secure-rest-api-lab listening on http://localhost:${port}`));
