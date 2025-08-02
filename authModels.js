import {db} from './db.js';

const signupUser = async (username, email, hashedPassword) => {
    const query = 'INSERT INTO users (username, email, password) VALUES (?, ?, ?)';
    const values = [username, email, hashedPassword];

    const [result] = await db.query(query, values);
    return result;
};

const findUser = async (email) => {
    const query = 'SELECT id, username, email, password FROM users WHERE email = ?';
    const values = [email];

    const [result] = await db.query(query, values);
    return result[0];
}

const findUserById = async(id) => {
    const query = 'SELECT username, email FROM users WHERE id = ?';
    const values = [id];

    const [results] = await db.query(query, values);
    return results[0];
}

const addRefreshToken = async(id, refreshToken, expiresAt) => {
    const query = 'INSERT INTO usertoken (user_id, token, expires_at, created_at) VALUES (?, ?, ?, ?)';
    const values = [id, refreshToken, expiresAt, new Date()];

    const [result] = await db.query(query, values);
    return result;
}

const findRefreshToken = async(token) => {
    const query = 'SELECT user_id, token, expires_at FROM usertoken WHERE token = ?';
    const values = [token];

    const [results] = await db.query(query, values);
    return results[0];
}

const deleteRefreshToken = async (token) => {
    const query = 'DELETE FROM usertoken WHERE token = ?';
    const values = [token];
    const [result] = await db.query(query, values);
    return result;
}


export {signupUser, findUser, findUserById, addRefreshToken, findRefreshToken, deleteRefreshToken};