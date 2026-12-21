# AWS Winter League 2026 — Submission Guide

Use this checklist to complete your Main Challenge submission cleanly.

## 1. Verify Locally & Capture Screenshots
1. Run unit tests:
   ```powershell
   .\venv\Scripts\python.exe -m unittest discover -s tests -v
   ```
2. Start the app locally:
   ```powershell
   .\venv\Scripts\python.exe app.py
   ```
3. Open `http://127.0.0.1:5000` and take screenshots for your AWS Builder Center article:
   - Home page (`/`) with sample scam presets and AWS Integration Status
   - Analysis Result page (`/analyze`) showing High Risk assessment + JSON download button
   - History & Analytics Dashboard (`/history`) showing risk breakdown bars
   - AWS Architecture page (`/architecture`)

## 2. Deploy to AWS (Recommended for Live Demo URL)
1. Deploy infrastructure with CloudFormation:
   ```bash
   aws cloudformation deploy --template-file infra/cloudformation.yaml --stack-name scamsathi-ai-infra --capabilities CAPABILITY_NAMED_IAM
   ```
2. Enable `amazon.nova-lite-v1:0` in the Amazon Bedrock console in your region.
3. Deploy the Flask app to AWS Elastic Beanstalk (`eb init`, `eb create`, `eb setenv ...`, `eb deploy`).
4. Verify `/health` returns `"status": "ok"` and shows Bedrock, DynamoDB, and S3 enabled.

## 3. Push Code to GitHub
1. Make sure `.env` is **not** committed (`.gitignore` already excludes `.env`, `venv/`, and `__pycache__/`).
2. Push your repository to GitHub (`git init`, `git add .`, `git commit -m "ScamSathi AI - AWS Winter League 2026"`, `git push`).

## 4. Publish on AWS Builder Center
1. Open **AWS Builder Center** and create a new technical article.
2. Copy the content from `AWS_BUILDER_CENTER_ARTICLE.md`.
3. Upload your screenshots and replace `<ADD_YOUR_GITHUB_REPO_URL>` and `<ADD_YOUR_LIVE_DEMO_URL>` with your actual links.
4. Publish the article and copy its public URL.

## 5. Submit to AWS Winter League 2026
Submit your project title (**ScamSathi AI**), GitHub repository URL, live demo URL (if deployed), and AWS Builder Center article URL according to the official Main Challenge submission form.
