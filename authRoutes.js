import {Router} from 'express';
const router  = Router();
import {signup, login, logout, profile, refresh} from './authControllers.js';
import {authenticateJWT} from './authMiddleware.js';


router.post('/signup', signup);
router.post('/login', login);
router.post('/logout', logout);

router.get('/profile', authenticateJWT, profile);

router.get('/refresh', refresh);

export default router;