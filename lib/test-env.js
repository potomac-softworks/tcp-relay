export const TEST_ENV_DEFAULTS = Object.freeze({
  PROXY_PORT: "3100",
  PROXY_URL: "ws://localhost:3100",
  ECHO_PORT: "7",
  ECHO_HOST: "echo",
  REDIS_PORT: "6379",
  REDIS_HOST: "redis",
  SMTP_PORT: "3025",
  SMTP_HOST: "mail",
  POP3_PORT: "3110",
  POP3_HOST: "mail",
  MYSQL_PORT: "3306",
  MYSQL_HOST: "mysql",
  MYSQL_PASSWORD: "admin",
  MYSQL_DATABASE: "testdb",
  PG_PORT: "5432",
  PG_HOST: "postgres",
  PG_PASSWORD: "admin",
  PG_DATABASE: "testdb",
  MONGO_PORT: "27017",
  MONGO_HOST: "mongo",
  MONGO_USER: "admin",
  MONGO_PASSWORD: "testdb",
  SSH_PORT: "2222",
  SSH_HOST: "sshd",
  SSH_USER: "admin",
  SSH_PASS: "admin",
  DNS_PORT: "53",
  DNS_HOST: "8.8.8.8",
});

export function getTestEnv(env = process.env) {
  return { ...TEST_ENV_DEFAULTS, ...env };
}
