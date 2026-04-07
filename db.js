const { Pool } = require("pg");

const pool = new Pool({
    user: "postgres",
    host: "localhost",
    database: "private_file_system",
    password: "Amazing@0911",
    port: 5432,
});

module.exports = pool;