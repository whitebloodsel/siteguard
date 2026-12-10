# SiteGuard

A serverless workplace safety checker on AWS. Upload a site photo, and SiteGuard finds every person, checks whether they're wearing a helmet, saves the result, and emails the safety team when someone isn't.

## Architecture

```mermaid
flowchart LR
  P[Site photo] --> S3[(S3)]
  S3 -- upload event --> L1[Lambda: check]
  L1 --> R[Rekognition PPE detection]
  L1 --> D[(DynamoDB)]
  L1 -- violation --> N[SNS email alert]
  U[Browser] --> G[API Gateway] --> L2[Lambda: api] --> D
```

## How it works

1. A photo uploaded to `plant-a/` in S3 triggers the check. The folder name is the site.
2. Rekognition finds each person and their safety gear. SiteGuard marks each person `wearing`, `missing` or `uncertain`.
3. Low-confidence detections go to **human review** instead of being guessed.
4. Results are saved to DynamoDB, and violations send an email through SNS.
5. The API returns recent checks and a compliance rate per site.

Required gear and confidence thresholds are environment variables, so each site can have its own rules without code changes.

## Tech

Python · AWS Lambda · S3 · Rekognition · DynamoDB · SNS · API Gateway · AWS SAM

## Run the tests (no AWS account needed)

```bash
pip install -r requirements-dev.txt
pytest
```

20 unit tests with AWS mocked, covering the safety rules, false detections, duplicate events and alerts.

## Deploy your own copy

```bash
sam build
sam deploy --guided   # asks for a bucket name and an alert email
```

## Behind the build

My first AWS project. Bedrock hit its daily limit on the word "hello", Textract wasn't available on my plan, and my account was locked to Sydney, so I built on Rekognition instead. Along the way I learned that AI models are confidently wrong sometimes, which is why SiteGuard has an "uncertain" answer instead of guessing.
