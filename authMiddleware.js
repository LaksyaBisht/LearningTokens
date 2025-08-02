import jwt from 'jsonwebtoken';
import {config} from 'dotenv';
config();

const authenticateJWT = (req, res, next) => {
    const authHeader = req.headers.authorization;

    if(!authHeader) {
        return res.status(401).json({message: "Access denied. No token provided"});
    }

    const token = authHeader.split(' ')[1];

    jwt.verify(token, process.env.ACCESS_TOKEN_SECRET, (err, user) => {
        if(err) {
            return res.status(403).json({message: "Invalid token"});
        }
        req.user = user;
        next();
    });
};

export {authenticateJWT};