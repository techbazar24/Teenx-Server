const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const multer = require('multer');
const { MongoClient, ServerApiVersion } = require('mongodb');
const bcrypt = require('bcryptjs');
const cloudinary = require('cloudinary').v2;
const { CloudinaryStorage } = require('multer-storage-cloudinary');
const { ObjectId } = require('mongodb'); // Make sure to import ObjectId

dotenv.config();
const app = express();
const port = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

// ✅ Cloudinary Configuration
cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET
});

// ✅ Cloudinary Storage for multer
const storage = new CloudinaryStorage({
    cloudinary: cloudinary,
    params: async (req, file) => ({
        folder: 'teenx_tips',
        allowed_formats: ['jpg', 'jpeg', 'png', 'mp4'],
        resource_type: file.mimetype.startsWith('video') ? 'video' : 'image'
    }),
});

const upload = multer({ storage });

// ✅ MongoDB Connection
const uri = process.env.MONGODB_URI;
let cachedClient = null;

async function connectToDatabase() {
    if (cachedClient && cachedClient.topology && cachedClient.topology.isConnected?.()) {
        return cachedClient;
    }

    const client = new MongoClient(uri, {
        serverApi: {
            version: ServerApiVersion.v1,
            strict: true,
            deprecationErrors: true,
        },
        connectTimeoutMS: 5000,
        socketTimeoutMS: 30000,
        maxPoolSize: 1,
        retryWrites: true,
        retryReads: true
    });

    try {
        await client.connect();
        await client.db('admin').command({ ping: 1 });
        cachedClient = client;
        return client;
    } catch (error) {
        console.error('MongoDB connection error:', error);
        cachedClient = null;
        throw error;
    }
}

// ✅ Signup Endpoint (Unchanged)
app.post('/signup', async (req, res) => {
    try {
        const { fullname, email, password, pin, guardianphonenumber, address, gender, dateOfBirth } = req.body;

        if (!fullname || !email || !password || !guardianphonenumber || !address || !gender || !dateOfBirth) {
            return res.status(400).json({ error: 'All fields are required' });
        }

        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const usersCollection = db.collection('Users');

        const existingUser = await usersCollection.findOne({ email });
        if (existingUser) {
            return res.status(409).json({ error: 'User with this email already exists' });
        }

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        const newUser = {
            fullname,
            email,
            password: hashedPassword,
            guardianphonenumber,
            address,
            gender,
            dateOfBirth: new Date(dateOfBirth),
            profileImage: `https://api.dicebear.com/7.x/initials/svg?seed=${fullname}`,
            parent: {
                email,
                guardianphonenumber,
                password: hashedPassword,
                pin: pin,
                createdAt: new Date()
            },
            createdAt: new Date()
        };

        const result = await usersCollection.insertOne(newUser);

        if (!result.acknowledged) {
            throw new Error('Failed to create user');
        }

        const userResponse = { ...newUser };
        delete userResponse.password;
        delete userResponse.parent.password;

        res.status(201).json(userResponse);

    } catch (error) {
        console.error('Signup error:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});
app.post('/login', async (req, res) => {
    try {
        const { email, password, guardianphonenumber, isparent, pin } = req.body;

        // Basic validation
        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password are required' });
        }

        if (isparent && (!guardianphonenumber || !pin)) {
            return res.status(400).json({ error: 'Phone number and pin are required for parent login' });
        }

        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const usersCollection = db.collection('Users');

        // Find user by email
        const user = await usersCollection.findOne({ email });
        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        if (isparent) {
            // Parent login logic
            if (user.guardianphonenumber !== guardianphonenumber) {
                return res.status(401).json({ error: 'Invalid guardian phone number' });
            }

            if (user.parent.pin === 'none') {
                return res.status(403).json({
                    error: 'Parent account not setup',
                    message: 'Parent needs to setup a pin first'
                });
            }

            if (user.parent.pin !== pin) {
                return res.status(401).json({ error: 'Invalid pin' });
            }

            // Verify parent password
            const isPasswordValid = await bcrypt.compare(password, user.parent.password);
            if (!isPasswordValid) {
                return res.status(401).json({ error: 'Invalid credentials' });
            }

            // Create response without sensitive data
            const parentResponse = {
                fullname: user.fullname,
                email: user.email,
                guardianphonenumber: user.guardianphonenumber,
                address: user.address,
                gender: user.gender,
                dateOfBirth: user.dateOfBirth,
                profileImage: user.profileImage,
                isparent: true,
                createdAt: user.createdAt
            };

            return res.status(200).json(parentResponse);
        } else {
            // Regular user login logic
            const isPasswordValid = await bcrypt.compare(password, user.password);
            if (!isPasswordValid) {
                return res.status(401).json({ error: 'Invalid credentials' });
            }

            // Create response without sensitive data
            const userResponse = {
                fullname: user.fullname,
                email: user.email,
                guardianphonenumber: user.guardianphonenumber,
                address: user.address,
                gender: user.gender,
                dateOfBirth: user.dateOfBirth,
                profileImage: user.profileImage,
                isparent: false,
                createdAt: user.createdAt
            };

            return res.status(200).json(userResponse);
        }

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// ✅ Get All Users (Unchanged)
app.get('/allusers', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const usersCollection = db.collection('Users');

        const users = await usersCollection.find(
            {},
            { projection: { password: 0, 'parent.password': 0 } }
        ).toArray();

        res.status(200).json(users);
    } catch (error) {
        console.error('Failed to fetch users:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});
app.patch('/parent/permissions', async (req, res) => {
    try {
        const { toggleName, value, userId } = req.body;

        // Validate input
        if (!toggleName || value === undefined || !userId) {
            return res.status(400).json({ error: 'Missing required fields' });
        }

        const validToggles = ['lockApp', 'lockReport', 'lockCommunity'];
        if (!validToggles.includes(toggleName)) {
            return res.status(400).json({ error: 'Invalid toggle name' });
        }

        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const usersCollection = db.collection('Users');

        // Update the specific permission
        const result = await usersCollection.updateOne(
            { _id: new ObjectId(userId) },
            { $set: { [`parent.permissions.${toggleName}`]: value } }
        );

        if (result.matchedCount === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        // Fetch the updated user to return the new permissions
        const updatedUser = await usersCollection.findOne(
            { _id: new ObjectId(userId) },
            { projection: { 'parent.permissions': 1 } }
        );

        res.status(200).json({
            message: 'Permission updated successfully',
            permissions: updatedUser.parent.permissions
        });

    } catch (error) {
        console.error('Failed to update permissions:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// ✅ Post a Report (Cloudinary Upload)
app.post('/reports', upload.single('image'), async (req, res) => {
    try {
        const { reportType, description, isAnonymous, name = 'name', email = 'user@gmail.com' } = req.body;
        const image = req.file;

        // Field validation
        if (!reportType || !description) {
            return res.status(400).json({ error: 'Report type and description are required' });
        }

        // If not anonymous, validate name and email
        if (isAnonymous === 'false' && (!name || !email)) {
            return res.status(400).json({ error: 'Name and email are required when not posting anonymously' });
        }

        // Construct report data
        const newReport = {
            reportType,
            description,
            isAnonymous: isAnonymous === 'true',
            name,
            email,
            createdAt: new Date()
        };

        // Add image URL if uploaded
        if (image) {
            newReport.imageUrl = image.path;
        }

        // Connect to MongoDB and insert report
        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const reportsCollection = db.collection('Reports');

        const result = await reportsCollection.insertOne(newReport);
        if (!result.acknowledged) {
            throw new Error('Failed to submit report');
        }

        res.status(201).json({
            message: 'Report submitted successfully',
            report: newReport
        });
    } catch (error) {
        console.error('POST /reports error:', error);
        res.status(500).json({ error: 'Failed to submit report' });
    }
});

// ✅ Get All Reports (Sorted by Newest)
app.get('/reports', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const reportsCollection = db.collection('Reports');

        const reports = await reportsCollection.find({})
            .sort({ createdAt: -1 }) // Sort by newest first
            .toArray();

        res.status(200).json(reports);
    } catch (error) {
        console.error('GET /reports error:', error);
        res.status(500).json({ error: 'Failed to fetch reports' });
    }
});

// ✅ Post a Tip (Cloudinary Upload)
app.post('/tips', upload.single('file'), async (req, res) => {
    try {
        const { profileImage, title, description } = req.body;
        const file = req.file;

        // Field validation
        if (!profileImage || !title || !description) {
            return res.status(400).json({ error: 'profileImage, title, and description are required' });
        }

        if (!file) {
            return res.status(400).json({ error: 'A file (image or video) is required' });
        }

        // Determine file type
        const isImage = file.mimetype.startsWith('image');
        const fileType = isImage ? 'image' : 'video';

        // Construct tip data
        const newTip = {
            profileImage,
            title: title.trim(),
            description: description.trim(),
            fileUrl: file.path, // Cloudinary returns hosted URL here
            fileType,
            createdAt: new Date()
        };

        // Connect to MongoDB and insert tip
        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const tipsCollection = db.collection('Tips');

        const result = await tipsCollection.insertOne(newTip);
        if (!result.acknowledged) {
            throw new Error('Failed to submit tip');
        }

        res.status(201).json({
            message: 'Tip submitted successfully',
            tip: newTip
        });
    } catch (error) {
        console.error('POST /tips error:', error);
        res.status(500).json({ error: 'Failed to submit tip' });
    }
});

// ✅ Get All Tips (Sorted by Newest)
app.get('/tips', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const tipsCollection = db.collection('Tips');

        const tips = await tipsCollection.find({})
            .sort({ createdAt: -1 }) // Sort by newest first
            .toArray();

        res.status(200).json(tips);
    } catch (error) {
        console.error('GET /tips error:', error);
        res.status(500).json({ error: 'Failed to fetch tips' });
    }
});

// const twilio = require('twilio');
// // Twilio SMS Sender
// async function sendSMS(to, body) {
//   const { TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_PHONE_NUMBER } = process.env;

//   if (!TWILIO_ACCOUNT_SID || !TWILIO_AUTH_TOKEN || !TWILIO_PHONE_NUMBER) {
//     console.log(`[Demo SMS] To: ${to} - Message: ${body}`);
//     return Promise.resolve();
//   }

//   const client = twilio(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN);

//   try {
//     const message = await client.messages.create({
//       body,
//       from: TWILIO_PHONE_NUMBER,
//       to
//     });
//     console.log('[Real SMS] Message SID:', message.sid);
//   } catch (error) {
//     console.error('Failed to send SMS via Twilio:', error.message);
//     throw error;
//   }
// }

async function sendSMS(to, body) {
  if (!process.env.TWILIO_ACCOUNT_SID || !process.env.TWILIO_AUTH_TOKEN || !process.env.TWILIO_PHONE_NUMBER) {
    console.log(`[Demo SMS] To: ${to} - Message: ${body}`);
    return Promise.resolve();
  }
  // If real credentials are present, send real SMS here (code omitted)
  // For demo, just print
  console.log(`[Real SMS] To: ${to} - Message: ${body}`);
  return Promise.resolve();
}

// Helper to get guardian phone with validation
function getGuardianPhone(user) {
  if (user.guardianphonenumber && user.guardianphonenumber.startsWith('+')) {
    return user.guardianphonenumber;
  }
  if (user.parent?.guardianphonenumber && user.parent.guardianphonenumber.startsWith('+')) {
    return user.parent.guardianphonenumber;
  }
  return null;
}

// Helper to push notification into parent's notifications array
async function pushNotification(usersCollection, childId, notification) {
  const child = await usersCollection.findOne({ _id: childId });
  if (child.parent) {
    if (!Array.isArray(child.parent.notifications)) {
      await usersCollection.updateOne({ _id: childId }, { $set: { 'parent.notifications': [] } });
    }
    await usersCollection.updateOne({ _id: childId }, { $push: { 'parent.notifications': notification } });
  }
}

app.post('/api/emergency/sos', async (req, res) => {
  try {
    const { childId, location } = req.body;

    if (!childId || !location) {
      return res.status(400).json({ error: 'Child ID and location are required' });
    }

    if (!ObjectId.isValid(childId)) {
      return res.status(400).json({ error: 'Invalid child ID format' });
    }

    const childObjectId = new ObjectId(childId);

    const client = await connectToDatabase();
    const db = client.db('Teenx');
    const usersCollection = db.collection('Users');

    const child = await usersCollection.findOne({ _id: childObjectId });
    if (!child) {
      return res.status(404).json({ error: 'Child not found' });
    }

    const phone = getGuardianPhone(child);
    if (!phone) {
      return res.status(400).json({ error: 'Invalid or missing guardian phone number (must start with +)' });
    }

    const notification = {
      title: 'SOS Emergency',
      location,
      timestamp: new Date(),
      childName: child.fullname,
      childImage: child.profileImage || '',
      childAddress: child.address,
      type: 'SOS'
    };

    try {
      await sendSMS(phone, `🚨 EMERGENCY! ${child.fullname} has triggered SOS.\nLocation: ${location}`);
    } catch (smsError) {
      console.error('SMS sending error:', smsError);
      return res.status(500).json({ error: 'Failed to send SMS to guardian' });
    }

    await pushNotification(usersCollection, childObjectId, notification);

    // Notify admins as well
    await usersCollection.updateMany(
      { isadmin: true },
      { $push: { adminNotifications: notification } }
    );

    res.status(200).json({ message: 'SOS alert sent successfully' });
  } catch (err) {
    console.error('SOS endpoint error:', err);
    res.status(500).json({ error: 'Server error while sending SOS alert' });
  }
});


app.post('/api/emergency/alert', async (req, res) => {
  try {
    const { childId, location, title, reportType } = req.body;

    if (!childId || !location || !reportType) {
      return res.status(400).json({ error: 'Child ID, location, and report type are required' });
    }

    if (!ObjectId.isValid(childId)) {
      return res.status(400).json({ error: 'Invalid child ID format' });
    }
    const childObjectId = new ObjectId(childId);

    const validReportTypes = [
      'Bullying',
      'Harassment',
      'Abuse',
      'Cyberbullying',
      'Unsafe Location',
      'Others'
    ];

    if (!validReportTypes.includes(reportType)) {
      return res.status(400).json({ error: 'Invalid report type' });
    }

    const client = await connectToDatabase();
    const db = client.db('Teenx');
    const usersCollection = db.collection('Users');

    const child = await usersCollection.findOne({ _id: childObjectId });
    if (!child) {
      return res.status(404).json({ error: 'Child not found' });
    }

    const phone = getGuardianPhone(child);
    if (!phone) {
      return res.status(400).json({
        error: 'Invalid or missing guardian phone number (must start with +)'
      });
    }

    const alertTitle = reportType === 'Others'
      ? title?.trim() || 'Emergency Alert'
      : `${reportType} Alert`;

    const notification = {
      title: alertTitle,
      location,
      timestamp: new Date(),
      childName: child.fullname,
      childImage: child.profileImage || '',
      childAddress: child.address,
      type: 'ALERT',
      reportType
    };

    const smsMessages = {
      'Bullying': `🚨 ${child.fullname} reports bullying at ${location}`,
      'Harassment': `🚨 ${child.fullname} reports harassment at ${location}`,
      'Abuse': `🚨 ${child.fullname} reports abuse at ${location}`,
      'Cyberbullying': `🚨 ${child.fullname} reports cyberbullying`,
      'Unsafe Location': `🚨 ${child.fullname} reports unsafe location: ${location}`,
      'Others': `⚠️ ${child.fullname} reports: ${title?.trim() || 'an emergency'} at ${location}`
    };

    try {
      await sendSMS(phone, smsMessages[reportType]);
      console.log('SMS sent successfully to guardian');
    } catch (smsError) {
      console.error('Twilio SMS error:', smsError);
      return res.status(500).json({ error: 'Failed to send SMS to guardian' });
    }

    await pushNotification(usersCollection, childObjectId, notification);

    await usersCollection.updateMany(
      { isadmin: true },
      { $push: { adminNotifications: notification } }
    );

    res.status(200).json({
      message: 'Alert sent successfully',
      notification
    });
  } catch (err) {
    console.error('Alert server error:', err);
    res.status(500).json({ error: 'Server error while sending alert' });
  }
});




// Continue with your existing base route...


// Add these endpoints before the base route ('/')

// Community Chat API Endpoints
const communityMessagesCollection = 'CommunityMessages';

// Post a new message
app.post('/community/messages', async (req, res) => {
    try {
        const { userId, fullname, profileImage, message } = req.body;

        if (!userId || !fullname || !message) {
            return res.status(400).json({ error: 'Missing required fields' });
        }

        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const messagesCollection = db.collection(communityMessagesCollection);

        const newMessage = {
            userId,
            fullname,
            profileImage: profileImage || `https://api.dicebear.com/7.x/initials/svg?seed=${fullname}`,
            message,
            createdAt: new Date()
        };

        const result = await messagesCollection.insertOne(newMessage);

        if (!result.acknowledged) {
            throw new Error('Failed to send message');
        }

        res.status(201).json(newMessage);
    } catch (error) {
        console.error('Failed to send message:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// Get all messages (sorted by newest first)
app.get('/community/messages', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const messagesCollection = db.collection(communityMessagesCollection);

        const messages = await messagesCollection.find({})
            .sort({ createdAt: -1 })
            .limit(100) // Limit to 100 most recent messages
            .toArray();

        res.status(200).json(messages.reverse()); // Reverse to show oldest first at the top
    } catch (error) {
        console.error('Failed to fetch messages:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// Delete a message (only for admin or message owner)
app.delete('/community/messages/:id', async (req, res) => {
    try {
        const { id } = req.params;
        const { userId, isadmin } = req.query;

        if (!ObjectId.isValid(id)) {
            return res.status(400).json({ error: 'Invalid message ID' });
        }

        const client = await connectToDatabase();
        const db = client.db('Teenx');
        const messagesCollection = db.collection(communityMessagesCollection);

        // Find the message first
        const message = await messagesCollection.findOne({ _id: new ObjectId(id) });
        if (!message) {
            return res.status(404).json({ error: 'Message not found' });
        }

        // Check if user is admin or message owner
        if (message.userId !== userId && isadmin !== 'true') {
            return res.status(403).json({ error: 'Not authorized to delete this message' });
        }

        const result = await messagesCollection.deleteOne({ _id: new ObjectId(id) });

        if (result.deletedCount === 0) {
            throw new Error('Failed to delete message');
        }

        res.status(200).json({ message: 'Message deleted successfully' });
    } catch (error) {
        console.error('Failed to delete message:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});


// ✅ Base Route
app.get('/', (req, res) => {
    res.send('Teenx is running');
});

module.exports = app;

if (require.main === module) {
    app.listen(port, () => {
        console.log(`Server running on port ${port}`);
    });
}
