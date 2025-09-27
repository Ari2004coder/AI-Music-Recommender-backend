const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const session = require('express-session');
const { check, validationResult } = require('express-validator');
require('dotenv').config();
const { GoogleGenerativeAI } = require('@google/generative-ai');
const { google } = require('googleapis');

const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json({ limit: '10mb' }));

// --- Session Middleware for Passport ---
app.use(session({
    secret: process.env.JWT_SECRET,
    resave: false,
    saveUninitialized: false,
}));

// --- Passport Middleware ---
app.use(passport.initialize());
app.use(passport.session());

// --- Database Connection ---
mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log('MongoDB connected successfully.'))
    .catch(err => console.error('MongoDB connection error:', err));

// --- Mongoose Schemas ---
const UserSchema = new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true, unique: true },
    password: { type: String },
    googleId: { type: String },
});
const User = mongoose.model('User', UserSchema);

const PlaylistSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    name: { type: String, required: true },
    criteria: { type: Object, required: true },
    songs: { type: Array, required: true },
    date: { type: Date, default: Date.now },
});
const Playlist = mongoose.model('Playlist', PlaylistSchema);

// --- Passport.js Google Strategy ---
passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: "/auth/google/callback"
  },
  async (accessToken, refreshToken, profile, done) => {
    try {
        let user = await User.findOne({ googleId: profile.id });
        if (user) {
            return done(null, user);
        } else {
            user = await User.findOne({ email: profile.emails[0].value });
            if (user) {
                user.googleId = profile.id;
                await user.save();
                return done(null, user);
            } else {
                const newUser = new User({
                    googleId: profile.id,
                    name: profile.displayName,
                    email: profile.emails[0].value,
                });
                await newUser.save();
                return done(null, newUser);
            }
        }
    } catch (err) {
        return done(err, false);
    }
  }
));

passport.serializeUser((user, done) => {
    done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
    try {
        const user = await User.findById(id);
        done(null, user);
    } catch (err) {
        done(err, null);
    }
});

// --- Authentication Middleware ---
const authMiddleware = (req, res, next) => {
    const token = req.header('x-auth-token');
    if (!token) {
        return res.status(401).json({ msg: 'No token, authorization denied' });
    }
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded.user;
        next();
    } catch (err) {
        res.status(401).json({ msg: 'Token is not valid' });
    }
};

// --- Authentication Routes ---
app.post('/api/auth/register', [
    check('name', 'Name is required').not().isEmpty(),
    check('email', 'Please include a valid email').isEmail(),
    check('password', 'Please enter a password with 6 or more characters').isLength({ min: 6 }),
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
    const { name, email, password } = req.body;
    try {
        let user = await User.findOne({ email });
        if (user) return res.status(400).json({ msg: 'User with this email already exists' });
        user = new User({ name, email, password });
        const salt = await bcrypt.genSalt(10);
        user.password = await bcrypt.hash(password, salt);
        await user.save();
        const payload = { user: { id: user.id } };
        jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '5h' }, (err, token) => {
            if (err) throw err;
            res.json({ token });
        });
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server error');
    }
});

app.post('/api/auth/login', [
    check('email', 'Please include a valid email').isEmail(),
    check('password', 'Password is required').exists(),
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
    const { email, password } = req.body;
    try {
        let user = await User.findOne({ email });
        if (!user || !user.password) return res.status(400).json({ msg: 'Invalid credentials or sign up with Google' });
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ msg: 'Invalid credentials' });
        const payload = { user: { id: user.id } };
        jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '5h' }, (err, token) => {
            if (err) throw err;
            res.json({ token });
        });
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server error');
    }
});

app.get('/api/auth/me', authMiddleware, async (req, res) => {
    try {
        const user = await User.findById(req.user.id).select('-password');
        if (!user) {
            return res.status(404).json({ msg: 'User not found' });
        }
        res.json(user);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});


// --- Google OAuth Routes ---
app.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'] }));

app.get('/auth/google/callback', passport.authenticate('google', { failureRedirect: '/login', session: false }), (req, res) => {
    const payload = { user: { id: req.user.id } };
    jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '5h' }, (err, token) => {
        if (err) throw err;
        const frontendUrl = process.env.NODE_ENV === 'production' 
            ? 'https://your-frontend-app.netlify.app' // IMPORTANT: Replace with your deployed frontend URL
            : 'http://localhost:5173';
        res.redirect(`${frontendUrl}?token=${token}`);
    });
});

// --- Playlist Routes (Protected) ---
app.post('/api/playlists', authMiddleware, async (req, res) => {
    const { name, criteria, songs } = req.body;
    try {
        const newPlaylist = new Playlist({ userId: req.user.id, name, criteria, songs });
        const playlist = await newPlaylist.save();
        res.json(playlist);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});
app.get('/api/playlists', authMiddleware, async (req, res) => {
    try {
        const playlists = await Playlist.find({ userId: req.user.id }).sort({ date: -1 });
        res.json(playlists);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});

// --- AI & API Logic ---
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);
const youtube = google.youtube({ version: 'v3', auth: process.env.YOUTUBE_API_KEY });

async function findYouTubeVideo(song) {
  const searchQuery = `${song.song} ${song.artist} official audio`;
  try {
    const response = await youtube.search.list({
      part: 'snippet',
      q: searchQuery,
      maxResults: 1,
      type: 'video',
    });
    const items = response.data.items;
    if (items && items.length > 0) {
      const videoId = items[0].id.videoId;
      return `https://www.youtube.com/embed/${videoId}`;
    }
    return null;
  } catch (error) {
    console.error('Error searching YouTube:', error.message);
    return null;
  }
}

async function getMusicRecommendations(criteria, excludeList = []) {
  const model = genAI.getGenerativeModel({ model: "gemini-2.5-flash" });
  let promptParts = ["Give me 5 music recommendations"];
  if (criteria.language) promptParts.push(`in the ${criteria.language} language`);
  if (criteria.genre) promptParts.push(`from the ${criteria.genre} genre`);
  if (criteria.mood) promptParts.push(`with a ${criteria.mood} mood`);
  if (criteria.theme) promptParts.push(`based on a '${criteria.theme}' theme`);
  if (criteria.occasion) promptParts.push(`suitable for a ${criteria.occasion}`);
  if (criteria.era) promptParts.push(`from the ${criteria.era}`);
  if (criteria.artist) promptParts.push(`similar to the artist ${criteria.artist}`);
  if (criteria.culturalOrigin) promptParts.push(`with a ${criteria.culturalOrigin} cultural origin`);
  const fullPrompt = promptParts.join(', ') + ".";
  let exclusionPrompt = '';
  if (excludeList.length > 0) {
      exclusionPrompt = `Do not include any of the following songs in your response: ${excludeList.join(', ')}.`;
  }
  const finalPrompt = `${fullPrompt} ${exclusionPrompt} Provide your response as a valid JSON array of objects. Each object must have "song" and "artist" properties. Do not include any other properties, introductory text, explanations, or markdown formatting.`;
  try {
    const result = await model.generateContent(finalPrompt);
    const response = await result.response;
    const text = response.text();
    if (!text) return { error: 'The model returned an empty response.' };
    const jsonResponse = text.replace(/```json/g, '').replace(/```/g, '').trim();
    let recommendations = JSON.parse(jsonResponse);
    const recommendationsWithVideos = await Promise.all(
      recommendations.map(async (track) => {
        const youtube_url = await findYouTubeVideo(track);
        return { ...track, youtube_url };
      })
    );
    return recommendationsWithVideos;
  } catch (error) {
    console.error('Error processing recommendations:', error);
    return { error: 'Failed to process the response from the AI model.' };
  }
}

app.post('/api/create-visual-playlist', async (req, res) => {
    const { imageData } = req.body;
    if (!imageData) {
        return res.status(400).json({ error: 'Image data is required' });
    }
    try {
        const imagePart = { inlineData: { data: imageData.split(',')[1], mimeType: 'image/jpeg' } };
        const model = genAI.getGenerativeModel({ model: "gemini-2.5-flash" });
        const recommendationPrompt = ["Analyze the mood, objects, colors, and setting of this image. Based on your analysis, generate 5 music recommendations that would be a perfect soundtrack for this image.", "Provide your response as a valid JSON object with two properties:", "1. 'description': A short, creative phrase describing the vibe of the image (e.g., 'A tranquil sunset over a calm ocean').", "2. 'songs': A JSON array where each object has 'song' and 'artist' properties.", "Do not include any other text, explanations, or markdown formatting. Just the raw JSON object.", imagePart];
        const result = await model.generateContent({ contents: [{ parts: recommendationPrompt }]});
        const responseText = await result.response.text();
        const parsedResponse = JSON.parse(responseText.replace(/```json/g, '').replace(/```/g, '').trim());
        const { description, songs } = parsedResponse;
        const recommendationsWithVideos = await Promise.all(songs.map(async (track) => {
            const youtube_url = await findYouTubeVideo(track);
            return { ...track, youtube_url };
        }));
        const artModel = genAI.getGenerativeModel({ model: "gemini-1.5-flash-image-preview" });
        const artPrompt = `Generate a beautiful, abstract piece of cover art representing this theme: "${description}"`;
        const artResult = await artModel.generateContent({ contents: [{ parts: [{text: artPrompt}] }] });
        const artResponse = await artResult.response;
        const artImagePart = artResponse.parts.find(part => part.inlineData);
        const playlistArtUrl = artImagePart ? `data:image/png;base64,${artImagePart.inlineData.data}` : null;
        const ttsModel = genAI.getGenerativeModel({ model: "gemini-2.5-flash-preview-tts" });
        const ttsPrompt = `Say this in a friendly and engaging radio host voice: Here is a playlist inspired by your picture, which I would describe as: ${description}. Let's get started.`;
        const ttsResult = await ttsModel.generateContent({ contents: [{ parts: [{ text: ttsPrompt }] }], generationConfig: { responseModalities: ["AUDIO"] } });
        const ttsResponse = await ttsResult.response;
        const audioPart = ttsResponse.parts.find(part => part.inlineData);
        const introAudioUrl = audioPart ? `data:${audioPart.inlineData.mimeType};base64,${audioPart.inlineData.data}` : null;
        res.json({
            recommendations: recommendationsWithVideos,
            playlistArtUrl,
            introAudioUrl,
            description,
        });
    } catch (error) {
        console.error('Error in visual playlist creation:', error);
        res.status(500).json({ error: 'Failed to create playlist from image.' });
    }
});

app.post('/api/recommendations', async (req, res) => {
    const { excludeList, ...criteria } = req.body;
    const recommendations = await getMusicRecommendations(criteria, excludeList);
    res.json(recommendations);
});

app.post('/api/lucky', async (req, res) => {
    const luckyGenres = ["Bollywood", "Pop", "Rock", "Indie", "Folk", "Electronic"];
    const luckyMoods = ["Happy", "Energetic", "Calm", "Romantic"];
    const luckyOccasions = ["Road Trip", "Party", "Studying"];
    const luckyEras = ["2020s", "2010s", "2000s", "1990s"];
    const randomCriteria = {
        genre: luckyGenres[Math.floor(Math.random() * luckyGenres.length)],
        mood: luckyMoods[Math.floor(Math.random() * luckyMoods.length)],
        era: luckyEras[Math.floor(Math.random() * luckyEras.length)],
    };
    const recommendations = await getMusicRecommendations(randomCriteria);
    res.json({ recommendations, criteria: randomCriteria });
});

app.post('/api/artist-bio', async (req, res) => {
    const { artistName } = req.body;
    if (!artistName) return res.status(400).json({ error: 'Artist name is required' });
    try {
        const model = genAI.getGenerativeModel({ model: "gemini-2.5-flash" });
        const prompt = `Provide a concise, one-paragraph biography for the music artist: "${artistName}". Focus on their musical style and key achievements.`;
        const result = await model.generateContent(prompt);
        const response = await result.response;
        const text = response.text();
        res.json({ bio: text });
    } catch (error) {
        console.error(`Error fetching bio for ${artistName}:`, error);
        res.status(500).json({ error: 'Failed to fetch artist biography.' });
    }
});

// Start Server
app.listen(port, () => {
  console.log(`✨ Server running on http://localhost:${port}`);
});

