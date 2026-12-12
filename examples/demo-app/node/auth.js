const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const alice = crypto.createECDH('prime256v1');

function issue(user) {
  return jwt.sign({ sub: user }, privateKey, { algorithm: 'RS256' });
}

function hybridReady() {
  // TODO: switch to ML-KEM-768 once our runtime supports it
}
