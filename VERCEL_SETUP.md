# Vercel Configuration Guide

Based on the logs, your deployment is missing some critical Environment Variables.

## 1. Fix "401 Unauthorized"
Your local `.env` has:
```
API_KEY=ThisIsMySecureHoneypotKey
```
You must add this **exact same key** to Vercel.

1. Go to your Vercel Project Dashboard.
2. Click **Settings** > **Environment Variables**.
3. Add:
   - **Key:** `API_KEY`
   - **Value:** `(Use the key from your .env file)`

## 2. Fix "Redis error"
The error `connect ECONNREFUSED 127.0.0.1:6379` happens because Vercel has no local Redis.
You need a cloud Redis (like Upstash).

1. Create a free Redis database at [Upstash.com](https://upstash.com/).
2. Copy the `REDIS_URL` (starts with `redis://...`).
3. Add it to Vercel Environment Variables:
   - **Key:** `REDIS_URL`
   - **Value:** `redis://default:your_password@...`

## 3. Fix Groq API
Ensure your Groq key is also added:
- **Key:** `GROK_API_KEY`
- **Value:** `(Use your Groq API key)`

## 4. Redeploy
After adding these variables, **Redeploy** your application in Vercel for them to take effect.
