// Synthetic vulnerable sample for SecretShield demonstration & testing (all values are FAKE)
const config = {
  awsAccessKey: "AKIAIOSFODNN7EXAMPLE",
  githubToken: "ghp_1234567890abcdef1234567890abcdef1234",
  dbUri: "postgresql://admin:Sup3rS3cretP@ss@db.internal.local:5432/prod",
  jwtSecret: "V3ryHArdC0d3dSecr3tK3yForDemo99",
  customApiToken: "9f8e7d6c5b4a3210ZyXwVuTsRqPoNmLk",
  // Safe placeholder ignored automatically:
  safeExample: "your_api_key_here",
  // Suppressed intentionally:
  testOnlyKey: "AKIAIOSFODNN7IGNORED", // secretshield:ignore
};

module.exports = config;
