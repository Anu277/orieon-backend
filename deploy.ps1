# Deploy to GCP Cloud Run using Cloud Build
# This script uses gcloud via PowerShell

param(
    [string]$Project = "orieon",
    [string]$Region = "asia-southeast1",
    [string]$Service = "orieon"
)

Write-Host "================================================" -ForegroundColor Cyan
Write-Host "Deploying $Service to GCP Cloud Run" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan

# Check if gcloud is installed
$gcloud = Get-Command gcloud -ErrorAction SilentlyContinue

if (-not $gcloud) {
    Write-Host "ERROR: gcloud CLI not found!" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please install Google Cloud SDK first:" -ForegroundColor Yellow
    Write-Host "  Download: https://cloud.google.com/sdk/docs/install" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Or use the web console:" -ForegroundColor Yellow
    Write-Host "  1. Go to: https://console.cloud.google.com/run?project=orieon" -ForegroundColor Yellow
    Write-Host "  2. Click service 'orieon'" -ForegroundColor Yellow
    Write-Host "  3. Click 'Edit and Deploy New Revision'" -ForegroundColor Yellow
    exit 1
}

Write-Host ""
Write-Host "[1/3] Verifying gcloud configuration..." -ForegroundColor Green

# Verify project
$currentProject = gcloud config get-value project 2>$null
if ($currentProject -ne $Project) {
    Write-Host "Setting project to $Project..." -ForegroundColor Yellow
    gcloud config set project $Project
}

Write-Host "Project: $Project" -ForegroundColor Green

# Check for env.gcp
Write-Host ""
Write-Host "[2/3] Checking environment file..." -ForegroundColor Green

if (-not (Test-Path "env.gcp")) {
    Write-Host "ERROR: env.gcp not found!" -ForegroundColor Red
    exit 1
}

Write-Host "env.gcp found" -ForegroundColor Green

# Deploy
Write-Host ""
Write-Host "[3/3] Deploying to Cloud Run..." -ForegroundColor Green
Write-Host ""

gcloud run deploy $Service `
    --region=$Region `
    --source=. `
    --env-vars-file=env.gcp `
    --allow-unauthenticated `
    --memory=2Gi `
    --cpu=2 `
    --timeout=3600

if ($LASTEXITCODE -eq 0) {
    Write-Host ""
    Write-Host "================================================" -ForegroundColor Green
    Write-Host "DEPLOYMENT SUCCESSFUL!" -ForegroundColor Green
    Write-Host "================================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "Service URL: https://api.orieon.in" -ForegroundColor Cyan
    Write-Host "Console: https://console.cloud.google.com/run/detail/$Region/$Service?project=$Project" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Verify deployment:" -ForegroundColor Yellow
    Write-Host "  curl https://api.orieon.in/health" -ForegroundColor Gray
    Write-Host ""
    Write-Host "View logs:" -ForegroundColor Yellow
    Write-Host "  gcloud run logs read $Service --region=$Region --limit=50" -ForegroundColor Gray
} else {
    Write-Host ""
    Write-Host "DEPLOYMENT FAILED!" -ForegroundColor Red
    Write-Host "Check the error message above" -ForegroundColor Red
    exit 1
}
