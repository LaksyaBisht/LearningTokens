import express from 'express';
import cookieParser from 'cookie-parser';
import router from './authRoutes.js';
import { config } from 'dotenv';
config();
import './db.js'; 


const app = express();
app.use(express.json());
app.use(cookieParser());

app.use('/', router)



app.listen(process.env.PORT || 3000, () =>{
    console.log(`Server is running on port ${process.env.PORT || 3000}`);
});


