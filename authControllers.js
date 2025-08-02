import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import {signupUser, findUser, findUserById, addRefreshToken, findRefreshToken, deleteRefreshToken} from './authModels.js';

const signup = async (req, res) =>{
    const {username, email, password} = req.body;

    if(!username || !email || !password) {
        return res.status(400).json({message: 'All fields are required'});
    }

    if(!email.endsWith('@vitbhopal.ac.in')) {
        return res.status(400).json({message: 'Emaill must be a valid vitbhopal.ac.in email'});
    }

    try{
        const hashedPassword = await bcrypt.hash(password, 10);
        await signupUser(username, email, hashedPassword);
        return res.status(201).json({message: "User successfully registered"});
    } catch (err) {
        console.error('Signup error:', err);
        return res.status(500).json({message: 'Server error during signup'});
    }
};

const login = async (req, res) => {
    const {email, password} = req.body;

    if(!email || !password) {
        res.status(400).json({message: "All fields are required"});
    }
    
    try{
        const person = await findUser(email);
        
        if(!person) {
            res.status(400).json({message: "No user found"});
        }

        const isMatch = await bcrypt.compare(password, person.password);
        
        if(!isMatch) {
            return res.status(400).json({message: "Incorrect password"});
        }
        
        const accessToken = jwt.sign(
            {  sub: person.id, username: person.username, email: person.email },
            process.env.ACCESS_TOKEN_SECRET,
            {expiresIn: '1m'}
        );
        
        const refreshToken = jwt.sign(
            { sub: person.id },
            process.env.REFRESH_TOKEN_SECRET,
            {expiresIn: '1h'}
        );

        const now = Date.now();

        const oneDayInMs = 24*60*60*1000;
        const expiresAtMs = now + oneDayInMs;

        const expiresAt = new Date(expiresAtMs);

        await addRefreshToken(person.id, refreshToken, expiresAt);
        
        res.cookie('refreshToken', refreshToken, {
            httpOnly: true,
            secure: false,
            sameSite: 'Lax',
            maxAge: 60*60*1000
        });

        res.status(200).json({
            message: "Successful login",
            accessToken
        })

    }   catch (err) {
        console.error("login error: ", err);
        res.status(500).json({message: "Internal Server error"});
    }   
}

const logout = async (req, res) => {
    const refreshToken = req.cookies.refreshToken;

    res.clearCookie('refreshToken', { httpOnly: true, sameSite: 'Lax', secure: false });

    if(!refreshToken) {
        return res.status(200).json({message: "Logout successful"});
    }

    try{
        await deleteRefreshToken(refreshToken);
        
    } catch (err) {
        console.error("Error during logout: ", err);
    }
    return res.status(200).json({message: "Logout successful"});
}

const profile = async(req, res) => {
    const {username, email} = req.user;
    return res.status(200).json({username: username, email: email});
}

const refresh = async (req, res) => {

    const refreshToken = req.cookies.refreshToken;

    if (!refreshToken) {
        return res.status(401).json({ message: "No refresh token found. Please login." });
    }
    
    try {
        const decoded = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);

        const found = await findRefreshToken(refreshToken);
        if (!found) {
            throw new Error("Invalid refresh token (revoked).");
        }
        
        const person = await findUserById(decoded.sub);
        if (!person) {
            throw new Error("User not found for token.");
        }

        const accessToken = jwt.sign(
            { sub: person.id, username: person.username, email: person.email },
            process.env.ACCESS_TOKEN_SECRET,
            { expiresIn: '1h' }
        );

        res.status(200).json({ accessToken });

    } catch (err) {

        res.clearCookie('refreshToken', { httpOnly: true, sameSite: 'Lax', secure: false });

        try {
            await deleteRefreshToken(refreshToken);
        } catch (dbErr) {
            console.error("Error deleting refresh token from DB:", dbErr);
        }
        
        console.error("Refresh token error:", err);
        return res.status(401).json({ message: "Invalid or expired refresh token. Please re-login." });
    }
};

export {signup, login, logout, profile, refresh};