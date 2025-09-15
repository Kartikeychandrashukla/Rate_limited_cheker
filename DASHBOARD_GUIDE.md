# Advanced Rate Limiter Dashboard - User Guide

## 🚀 Overview

This dashboard provides a comprehensive interface for testing and monitoring an advanced rate limiting system with behavior tracking and security detection features.

## 🎮 Traffic Simulation

### Getting Started
1. **Select Configuration Options:**
   - **API Type**: Choose which endpoint to test
   - **User Behavior**: Determines how requests are made
   - **Traffic Intensity**: Controls request volume and frequency
   - **Duration**: How long to run the test (5-300 seconds)

2. **Click "Start Simulation"** to begin traffic generation

### API Types Explained

#### Authentication APIs (High Security Risk)
- **login**: User authentication attempts (5 req/5min)
- **signup**: New account creation (3 req/1hour)
- **password-reset**: Password recovery (3 req/1hour)
- **2fa**: Two-factor authentication (10 req/5min)

#### Payment APIs (Critical Security Risk)
- **payment**: Payment processing (10 req/1hour)
- **refund**: Refund requests (5 req/1hour)
- **subscription**: Subscription changes (20 req/1hour)
- **billing**: Billing inquiries (50 req/1hour)

#### Social Media APIs (Medium Risk)
- **post**: Create social posts (50 req/1hour)
- **like**: Like/react to content (1000 req/1hour)
- **comment**: Post comments (100 req/1hour)
- **follow**: Follow/unfollow users (200 req/1hour)
- **dm**: Direct messages (500 req/1hour)

#### File Operations (Resource Intensive)
- **upload**: File uploads (20 req/1hour)
- **download**: File downloads (100 req/1hour)
- **thumbnail**: Image thumbnails (50 req/1hour)
- **virus-scan**: Virus scanning (30 req/1hour)

#### AI/ML APIs (Compute Intensive)
- **ai-chat**: AI chat requests (100 req/1hour)
- **image-generation**: AI image generation (10 req/1hour)
- **translation**: Text translation (500 req/1hour)

### User Behaviors

#### Normal Users (Recommended for first test)
- **Pool Size**: 100 different users
- **Pattern**: Respects rate limits naturally
- **Trust Building**: Gradually builds trust over time
- **Expected Outcome**: Most requests succeed, trust levels improve

#### Aggressive Users
- **Pool Size**: 10 users making many requests
- **Pattern**: Fast, frequent requests
- **Rate Limiting**: Often hits rate limits
- **Expected Outcome**: High block rate, trust levels degrade

#### Mixed Behavior
- **Pool Size**: 50 users with varied patterns
- **Pattern**: Combination of normal and aggressive
- **Results**: Moderate block rate, mixed trust levels

#### Bot-like Behavior
- **Pool Size**: 5 automated users
- **Pattern**: Very predictable, fast requests
- **Security Triggers**: Activates security detection
- **Expected Outcome**: Security alerts, rapid trust degradation

### Traffic Intensity Levels

#### Light (1-5 req/s)
- **Use Case**: Testing basic functionality
- **Characteristics**: Gentle pace, minimal load
- **Good For**: Understanding baseline behavior

#### Moderate (5-15 req/s)
- **Use Case**: Normal load testing
- **Characteristics**: Steady request flow
- **Good For**: Realistic usage simulation

#### Heavy (15-50 req/s)
- **Use Case**: Stress testing
- **Characteristics**: High volume requests
- **Good For**: Testing rate limit effectiveness

#### Extreme (50+ req/s)
- **Use Case**: Maximum pressure testing
- **Characteristics**: Maximum load
- **Good For**: Breaking point analysis

## 🛡️ Security Testing

### Overview
The Security Test simulates 5 different attack scenarios to verify the rate limiter's protection capabilities.

### Attack Scenarios

1. **Brute Force Login Attack**
   - 30 rapid login attempts from 3 attackers
   - Tests authentication protection
   - Should trigger high block rates

2. **Payment Fraud Detection**
   - 25 suspicious payment attempts from 2 users
   - Tests financial endpoint protection
   - Should activate security alerts

3. **Upload Bombing Attack**
   - 40 file upload attempts from 2 users
   - Tests resource protection
   - Should limit resource consumption

4. **API Scraping Bot**
   - 100 search requests from 1 bot
   - Tests automated access protection
   - Should detect bot patterns

5. **Social Media Spam**
   - 60 post attempts from 3 spammers
   - Tests content protection
   - Should prevent spam campaigns

### Expected Results
- **Good Protection**: 70%+ block rate on attacks
- **Moderate Protection**: 30-70% block rate
- **Insufficient Protection**: <30% block rate (needs tuning)

## 📊 Monitoring Features

### Real-time Statistics
- **Total Requests**: All requests since server start
- **Blocked Requests**: Rate limited requests
- **Active Users**: Number of tracked user profiles
- **Security Alerts**: Suspicious activities detected
- **Server Performance**: Uptime and memory usage

### User Behavior Tracking

#### Trust Levels
- **Trusted** (95-100 score): Bonus rate limits (+100%)
- **Good** (80-94 score): Bonus rate limits (+50%)
- **Neutral** (60-79 score): Standard rate limits
- **Suspicious** (30-59 score): Reduced limits (-70%)
- **Blocked** (0-29 score): Minimal limits (-90%)

#### Risk Levels
- **Low**: Normal user behavior
- **Medium**: Some suspicious patterns
- **High**: Multiple risk factors
- **Critical**: Dangerous behavior detected

### Activity Log Features

#### Log Types
- **Success** (Green): Successful requests and operations
- **Warning** (Yellow): Rate limits and cautions
- **Danger** (Red): Blocked requests and errors
- **Info** (Blue): General information and progress
- **Security** (Purple): Security alerts and threats

#### Detailed Information
- User trust levels and behavior scores
- Rate limit usage and remaining capacity
- Security risk scores and detection factors
- Response times and performance metrics

## 🔧 Admin Features

### Data Management
- **Reset Data**: Clear all tracking data
- **View API Types**: Browse configured endpoints
- **Monitor Users**: Track user behavior patterns

### Performance Monitoring
- **Memory Usage**: Track server resource consumption
- **Request Rates**: Monitor throughput
- **Error Rates**: Track system health

## 💡 Best Practices

### Getting Started
1. Start with **Normal users** and **Light intensity**
2. Watch the activity log for baseline behavior
3. Gradually increase intensity to see rate limiting
4. Try different API types to understand varying limits

### Understanding Results
- **High block rates** indicate effective protection
- **Trust level changes** show the behavior tracking working
- **Security alerts** demonstrate threat detection
- **Performance metrics** help optimize settings

### Troubleshooting
- If no requests are logged, check server connection
- If all requests are blocked, try reducing intensity
- If no security alerts appear, try aggressive/bot behavior
- Use the browser's developer tools for detailed network info

## 🚨 Important Notes

### Rate Limit Persistence
- User data persists until server restart or manual reset
- Trust levels carry over between simulations
- Previous behavior affects future request limits

### Security Detection
- Multiple factors contribute to security scoring
- Some attacks may take time to detect
- Trust degradation is faster than trust building

### Performance Impact
- Extreme simulations may impact browser performance
- Large simulations generate lots of log data
- Consider clearing logs periodically during long tests

## 📈 Interpreting Charts

### Request Rate Chart
- **Green Line**: Successful requests over time
- **Red Line**: Blocked requests over time
- **Spikes**: Indicate bursts of activity
- **Trends**: Show system response patterns

### API Usage Distribution
- **Pie Chart**: Shows which APIs are being used
- **Colors**: Different APIs have different colors
- **Size**: Proportional to usage volume

## 🎯 Example Scenarios

### Scenario 1: Baseline Testing
1. Select "Random" API type
2. Choose "Normal" user behavior
3. Set "Light" intensity for 30 seconds
4. Observe: Low block rate, improving trust levels

### Scenario 2: Rate Limit Testing
1. Select "login" API type
2. Choose "Aggressive" behavior
3. Set "Heavy" intensity for 60 seconds
4. Observe: High block rate, degrading trust

### Scenario 3: Security Detection
1. Run the Security Test
2. Watch for security alerts
3. Check user trust level changes
4. Review attack blocking effectiveness

This dashboard provides a comprehensive view into modern rate limiting with advanced features like user behavior tracking, security detection, and adaptive limits based on trust levels.
