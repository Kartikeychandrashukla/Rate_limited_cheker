// advanced-server.js - Production-Ready Distributed Rate Limiter
// Complete implementation with behavior tracking, security detection, and real-time analytics

const express = require('express');
const path = require('path');
const fs = require('fs');
const app = express();

// =====================================================
// CONFIGURATION - All Settings in One Place
// =====================================================

const CONFIG = {
    // API Type-specific configurations with realistic business limits
    apiTypes: {
        // Authentication APIs - Critical security endpoints
        'login': { maxRequests: 5, timeWindow: 300000, cost: 'medium', riskLevel: 'high', description: 'User login attempts' },
        'signup': { maxRequests: 3, timeWindow: 3600000, cost: 'high', riskLevel: 'high', description: 'New account creation' },
        'password-reset': { maxRequests: 3, timeWindow: 3600000, cost: 'medium', riskLevel: 'high', description: 'Password recovery' },
        '2fa': { maxRequests: 10, timeWindow: 300000, cost: 'low', riskLevel: 'medium', description: 'Two-factor authentication' },
        
        // Payment APIs - Financial operations (extremely strict)
        'payment': { maxRequests: 10, timeWindow: 3600000, cost: 'very-high', riskLevel: 'critical', description: 'Payment processing' },
        'refund': { maxRequests: 5, timeWindow: 3600000, cost: 'high', riskLevel: 'high', description: 'Refund requests' },
        'subscription': { maxRequests: 20, timeWindow: 3600000, cost: 'medium', riskLevel: 'medium', description: 'Subscription changes' },
        'billing': { maxRequests: 50, timeWindow: 3600000, cost: 'low', riskLevel: 'low', description: 'Billing inquiries' },
        
        // Social Media APIs - User interaction endpoints
        'post': { maxRequests: 50, timeWindow: 3600000, cost: 'medium', riskLevel: 'medium', description: 'Create social posts' },
        'like': { maxRequests: 1000, timeWindow: 3600000, cost: 'low', riskLevel: 'low', description: 'Like/react to content' },
        'comment': { maxRequests: 100, timeWindow: 3600000, cost: 'medium', riskLevel: 'medium', description: 'Post comments' },
        'follow': { maxRequests: 200, timeWindow: 3600000, cost: 'low', riskLevel: 'low', description: 'Follow/unfollow users' },
        'dm': { maxRequests: 500, timeWindow: 3600000, cost: 'medium', riskLevel: 'medium', description: 'Direct messages' },
        
        // File Operations - Resource-intensive operations
        'upload': { maxRequests: 20, timeWindow: 3600000, cost: 'very-high', riskLevel: 'high', description: 'File uploads' },
        'download': { maxRequests: 100, timeWindow: 3600000, cost: 'high', riskLevel: 'medium', description: 'File downloads' },
        'thumbnail': { maxRequests: 50, timeWindow: 3600000, cost: 'high', riskLevel: 'medium', description: 'Image thumbnails' },
        'virus-scan': { maxRequests: 30, timeWindow: 3600000, cost: 'very-high', riskLevel: 'high', description: 'Virus scanning' },
        
        // Search & Data APIs - High-volume operations
        'search': { maxRequests: 1000, timeWindow: 3600000, cost: 'low', riskLevel: 'low', description: 'Search queries' },
        'autocomplete': { maxRequests: 5000, timeWindow: 3600000, cost: 'very-low', riskLevel: 'very-low', description: 'Search suggestions' },
        'analytics': { maxRequests: 100, timeWindow: 3600000, cost: 'high', riskLevel: 'low', description: 'Analytics queries' },
        'export': { maxRequests: 5, timeWindow: 3600000, cost: 'very-high', riskLevel: 'medium', description: 'Data export' },
        
        // AI/ML APIs - Compute-intensive operations
        'ai-chat': { maxRequests: 100, timeWindow: 3600000, cost: 'very-high', riskLevel: 'medium', description: 'AI chat requests' },
        'image-generation': { maxRequests: 10, timeWindow: 3600000, cost: 'extreme', riskLevel: 'medium', description: 'AI image generation' },
        'translation': { maxRequests: 500, timeWindow: 3600000, cost: 'medium', riskLevel: 'low', description: 'Text translation' },
        'content-moderation': { maxRequests: 200, timeWindow: 3600000, cost: 'high', riskLevel: 'medium', description: 'Content filtering' },
        
        // Communication APIs - External service calls
        'email': { maxRequests: 100, timeWindow: 3600000, cost: 'medium', riskLevel: 'medium', description: 'Email sending' },
        'sms': { maxRequests: 50, timeWindow: 3600000, cost: 'high', riskLevel: 'high', description: 'SMS messaging' },
        'push-notification': { maxRequests: 1000, timeWindow: 3600000, cost: 'low', riskLevel: 'low', description: 'Push notifications' },
        'webhook': { maxRequests: 500, timeWindow: 3600000, cost: 'medium', riskLevel: 'medium', description: 'Webhook delivery' },
        
        // Gaming APIs - High-frequency operations
        'game-action': { maxRequests: 10000, timeWindow: 3600000, cost: 'low', riskLevel: 'low', description: 'Game actions' },
        'leaderboard': { maxRequests: 100, timeWindow: 3600000, cost: 'medium', riskLevel: 'low', description: 'Leaderboard updates' },
        'achievement': { maxRequests: 50, timeWindow: 3600000, cost: 'low', riskLevel: 'low', description: 'Achievement unlocks' },
        'matchmaking': { maxRequests: 200, timeWindow: 3600000, cost: 'medium', riskLevel: 'low', description: 'Player matching' }
    },
    
    // Default endpoint configurations
    defaultLimits: {
        protected: { maxRequests: 100, timeWindow: 3600000, name: 'Protected API', riskLevel: 'medium' },
        upload: { maxRequests: 20, timeWindow: 3600000, name: 'Upload API', riskLevel: 'high' },
        social: { maxRequests: 200, timeWindow: 3600000, name: 'Social API', riskLevel: 'medium' },
        search: { maxRequests: 1000, timeWindow: 3600000, name: 'Search API', riskLevel: 'low' }
    },
    
    // Server configuration
    server: {
        port: process.env.PORT || 3000,
        enableDetailedLogging: true,
        enableSecurityFeatures: true,
        enableAnalytics: true,
        enableBehaviorTracking: true,
        cleanupIntervalMinutes: 10,
        maxUsersInMemory: 10000,
        maxEventsPerUser: 1000
    },
    
    // Security thresholds
    security: {
        suspiciousRequestThreshold: 50,      // Requests in 5 minutes
        criticalApiLimit: 5,                 // Critical API calls before flagging
        highRiskApiLimit: 15,                // High-risk API calls before flagging
        diverseApiThreshold: 10,             // Different APIs used suspiciously
        behaviorScoreDecrement: 2,           // Points lost per blocked request
        behaviorScoreIncrement: 0.1          // Points gained per successful request
    }
};

// =====================================================
// DATA STORAGE - In-Memory Maps for Production Use
// =====================================================

const requestCounts = new Map();           // Rate limiting data: userId:apiType -> [timestamps]
const securityEvents = new Map();         // Security events: userId -> [events]
const userBehaviorProfiles = new Map();   // User profiles: userId -> profile
const systemStats = {
    startTime: Date.now(),
    totalRequests: 0,
    totalBlocked: 0,
    totalUsers: 0,
    securityAlerts: 0
};

// =====================================================
// LOGGING SYSTEM - Beautiful Colored Console Output
// =====================================================

const colors = {
    reset: '\x1b[0m', red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
    blue: '\x1b[34m', magenta: '\x1b[35m', cyan: '\x1b[36m', white: '\x1b[37m',
    gray: '\x1b[90m', bright: '\x1b[1m'
};

function log(message, type = 'info') {
    if (!CONFIG.server.enableDetailedLogging) return;
    
    const timestamp = new Date().toISOString().substr(11, 8);
    let colorCode, prefix;
    
    switch(type) {
        case 'success': colorCode = colors.green; prefix = '✅ SUCCESS'; break;
        case 'warning': colorCode = colors.yellow; prefix = '⚠️  WARNING'; break;
        case 'error': colorCode = colors.red; prefix = '❌ ERROR'; break;
        case 'rate_limit': colorCode = colors.magenta; prefix = '🚫 BLOCKED'; break;
        case 'security': colorCode = colors.red + colors.bright; prefix = '🛡️  SECURITY'; break;
        case 'behavior': colorCode = colors.cyan; prefix = '👤 BEHAVIOR'; break;
        case 'cleanup': colorCode = colors.gray; prefix = '🧹 CLEANUP'; break;
        case 'admin': colorCode = colors.yellow + colors.bright; prefix = '🔧 ADMIN'; break;
        case 'startup': colorCode = colors.green + colors.bright; prefix = '🚀 STARTUP'; break;
        default: colorCode = colors.blue; prefix = 'ℹ️  INFO'; break;
    }
    
    console.log(`${colorCode}[${timestamp}] ${prefix}: ${message}${colors.reset}`);
}

// =====================================================
// USER BEHAVIOR TRACKING - Advanced Analytics Engine
// =====================================================

function createUserProfile(userId) {
    return {
        userId: userId,
        totalRequests: 0,
        blockedRequests: 0,
        successfulRequests: 0,
        behaviorScore: 100,                    // Start with perfect score
        trustLevel: 'new',                     // new -> good -> trusted -> suspicious -> blocked
        riskLevel: 'low',                      // low -> medium -> high -> critical
        
        // Timestamps
        firstSeen: Date.now(),
        lastSeen: Date.now(),
        lastActivity: Date.now(),
        
        // API usage patterns
        apiTypeUsage: {},                      // API type -> usage stats
        hourlyPattern: new Array(24).fill(0), // Activity by hour
        dailyStats: {},                        // Activity by day
        
        // Behavioral flags
        flags: {
            rapidFire: false,                  // Making too many requests quickly
            apiDiversity: false,               // Using too many different APIs
            suspiciousHours: false,            // Active during unusual hours
            geographicAnomaly: false,          // Multiple locations
            patternBreak: false                // Sudden behavior change
        },
        
        // Security metrics
        securityMetrics: {
            suspiciousActivityCount: 0,
            failedAuthAttempts: 0,
            criticalApiUsage: 0,
            highRiskApiUsage: 0,
            lastSecurityEvent: null
        },
        
        // Performance metrics
        performance: {
            averageResponseTime: 0,
            slowRequestCount: 0,
            errorRate: 0,
            consecutiveErrors: 0
        }
    };
}

function updateUserBehaviorProfile(userId, apiType, allowed, responseTime = 0) {
    if (!CONFIG.server.enableBehaviorTracking) return;
    
    let profile = userBehaviorProfiles.get(userId);
    if (!profile) {
        profile = createUserProfile(userId);
        userBehaviorProfiles.set(userId, profile);
        systemStats.totalUsers++;
    }
    
    // Update basic counters
    profile.totalRequests++;
    profile.lastSeen = Date.now();
    profile.lastActivity = Date.now();
    systemStats.totalRequests++;
    
    if (allowed) {
        profile.successfulRequests++;
        profile.behaviorScore = Math.min(100, profile.behaviorScore + CONFIG.security.behaviorScoreIncrement);
    } else {
        profile.blockedRequests++;
        profile.behaviorScore = Math.max(0, profile.behaviorScore - CONFIG.security.behaviorScoreDecrement);
        systemStats.totalBlocked++;
    }
    
    // Update API usage patterns
    if (!profile.apiTypeUsage[apiType]) {
        profile.apiTypeUsage[apiType] = {
            attempts: 0,
            blocked: 0,
            successful: 0,
            lastUsed: Date.now(),
            averageResponseTime: 0
        };
    }
    
    const apiStats = profile.apiTypeUsage[apiType];
    apiStats.attempts++;
    apiStats.lastUsed = Date.now();
    
    if (allowed) {
        apiStats.successful++;
        if (responseTime > 0) {
            apiStats.averageResponseTime = (apiStats.averageResponseTime + responseTime) / 2;
        }
    } else {
        apiStats.blocked++;
    }
    
    // Update hourly activity pattern
    const hour = new Date().getHours();
    profile.hourlyPattern[hour]++;
    
    // Update trust level based on behavior score
    updateTrustLevel(profile);
    
    // Update risk level based on various factors
    updateRiskLevel(profile, apiType);
    
    // Log significant behavior changes
    if (profile.totalRequests % 25 === 0) {
        log(`User ${userId.substr(0,8)}: Score ${Math.round(profile.behaviorScore)}, Trust: ${profile.trustLevel}, Risk: ${profile.riskLevel}, Total: ${profile.totalRequests}`, 'behavior');
    }
}

function updateTrustLevel(profile) {
    const score = profile.behaviorScore;
    const oldTrust = profile.trustLevel;
    
    if (score >= 95) profile.trustLevel = 'trusted';
    else if (score >= 80) profile.trustLevel = 'good';
    else if (score >= 60) profile.trustLevel = 'neutral';
    else if (score >= 30) profile.trustLevel = 'suspicious';
    else profile.trustLevel = 'blocked';
    
    if (oldTrust !== profile.trustLevel) {
        log(`User ${profile.userId.substr(0,8)} trust level changed: ${oldTrust} → ${profile.trustLevel}`, 'behavior');
    }
}

function updateRiskLevel(profile, apiType) {
    const config = CONFIG.apiTypes[apiType];
    let riskFactors = 0;
    
    // Check for high-risk API usage
    if (config?.riskLevel === 'critical') riskFactors += 3;
    else if (config?.riskLevel === 'high') riskFactors += 2;
    else if (config?.riskLevel === 'medium') riskFactors += 1;
    
    // Check block rate
    const blockRate = profile.blockedRequests / profile.totalRequests;
    if (blockRate > 0.5) riskFactors += 3;
    else if (blockRate > 0.3) riskFactors += 2;
    else if (blockRate > 0.1) riskFactors += 1;
    
    // Check API diversity (using too many different APIs)
    const uniqueApis = Object.keys(profile.apiTypeUsage).length;
    if (uniqueApis > 15) riskFactors += 2;
    else if (uniqueApis > 10) riskFactors += 1;
    
    // Determine risk level
    const oldRisk = profile.riskLevel;
    if (riskFactors >= 6) profile.riskLevel = 'critical';
    else if (riskFactors >= 4) profile.riskLevel = 'high';
    else if (riskFactors >= 2) profile.riskLevel = 'medium';
    else profile.riskLevel = 'low';
    
    if (oldRisk !== profile.riskLevel) {
        log(`User ${profile.userId.substr(0,8)} risk level changed: ${oldRisk} → ${profile.riskLevel}`, 'security');
    }
}

// =====================================================
// SECURITY DETECTION - Advanced Threat Analysis
// =====================================================

function detectSuspiciousActivity(userId, apiType) {
    if (!CONFIG.server.enableSecurityFeatures) return { isSuspicious: false, riskScore: 0 };
    
    const events = securityEvents.get(userId) || [];
    const now = Date.now();
    const recentEvents = events.filter(event => event.timestamp > now - 300000); // Last 5 minutes
    
    let suspiciousFactors = [];
    let riskScore = 0;
    
    // 1. Rapid fire detection
    if (recentEvents.length > CONFIG.security.suspiciousRequestThreshold) {
        suspiciousFactors.push('rapid_fire');
        riskScore += 30;
    }
    
    // 2. Critical API abuse
    const criticalApiCalls = recentEvents.filter(e => 
        CONFIG.apiTypes[e.apiType]?.riskLevel === 'critical'
    ).length;
    if (criticalApiCalls > CONFIG.security.criticalApiLimit) {
        suspiciousFactors.push('critical_api_abuse');
        riskScore += 40;
    }
    
    // 3. High-risk API abuse
    const highRiskCalls = recentEvents.filter(e => 
        CONFIG.apiTypes[e.apiType]?.riskLevel === 'high'
    ).length;
    if (highRiskCalls > CONFIG.security.highRiskApiLimit) {
        suspiciousFactors.push('high_risk_api_abuse');
        riskScore += 25;
    }
    
    // 4. API diversity abuse
    const uniqueApis = new Set(recentEvents.map(e => e.apiType)).size;
    if (uniqueApis > CONFIG.security.diverseApiThreshold) {
        suspiciousFactors.push('diverse_api_abuse');
        riskScore += 20;
    }
    
    // 5. Failed authentication pattern
    const failedAuths = recentEvents.filter(e => 
        ['login', 'signup', '2fa'].includes(e.apiType) && e.eventType === 'REQUEST_BLOCKED'
    ).length;
    if (failedAuths > 10) {
        suspiciousFactors.push('auth_brute_force');
        riskScore += 35;
    }
    
    // 6. Unusual time pattern
    const hour = new Date().getHours();
    if (hour >= 2 && hour <= 5) { // 2 AM - 5 AM is suspicious for most apps
        const nightActivity = recentEvents.filter(e => {
            const eventHour = new Date(e.timestamp).getHours();
            return eventHour >= 2 && eventHour <= 5;
        }).length;
        if (nightActivity > 20) {
            suspiciousFactors.push('unusual_hours');
            riskScore += 15;
        }
    }
    
    const isSuspicious = riskScore > 40 || suspiciousFactors.length >= 3;
    
    if (isSuspicious) {
        systemStats.securityAlerts++;
    }
    
    return {
        isSuspicious,
        riskScore: Math.min(100, riskScore),
        factors: suspiciousFactors,
        details: {
            recentEventCount: recentEvents.length,
            criticalApiCalls,
            highRiskCalls,
            uniqueApisUsed: uniqueApis,
            failedAuthAttempts: failedAuths,
            timeWindow: '5 minutes'
        }
    };
}

function logSecurityEvent(userId, apiType, eventType, details = {}) {
    if (!securityEvents.has(userId)) {
        securityEvents.set(userId, []);
    }
    
    const events = securityEvents.get(userId);
    events.push({
        timestamp: Date.now(),
        apiType: apiType || 'unknown',
        eventType,
        details,
        userAgent: 'rate-limiter-simulation',
        source: 'advanced-rate-limiter'
    });
    
    // Keep memory usage reasonable
    if (events.length > CONFIG.server.maxEventsPerUser) {
        securityEvents.set(userId, events.slice(-Math.floor(CONFIG.server.maxEventsPerUser / 2)));
    }
    
    // Log critical security events
    if (eventType === 'SUSPICIOUS_ACTIVITY_DETECTED' || eventType === 'CRITICAL_THREAT_DETECTED') {
        log(`Security Alert - User ${userId.substr(0,8)}: ${eventType} on ${apiType}`, 'security');
    }
}

// =====================================================
// RATE LIMITING ENGINE - Core Business Logic
// =====================================================

function calculateEffectiveLimit(baseLimit, userProfile, securityAnalysis) {
    let effectiveLimit = baseLimit;
    
    // Apply trust-based multipliers
    if (userProfile) {
        switch (userProfile.trustLevel) {
            case 'trusted':
                effectiveLimit = Math.floor(effectiveLimit * 2.0);   // 100% bonus
                break;
            case 'good':
                effectiveLimit = Math.floor(effectiveLimit * 1.5);   // 50% bonus
                break;
            case 'neutral':
                effectiveLimit = Math.floor(effectiveLimit * 1.0);   // No change
                break;
            case 'suspicious':
                effectiveLimit = Math.floor(effectiveLimit * 0.3);   // 70% reduction
                break;
            case 'blocked':
                effectiveLimit = Math.floor(effectiveLimit * 0.1);   // 90% reduction
                break;
        }
    }
    
    // Apply security-based restrictions
    if (securityAnalysis.isSuspicious) {
        effectiveLimit = Math.floor(effectiveLimit * 0.2); // 80% reduction for suspicious activity
    }
    
    return Math.max(1, effectiveLimit); // Always allow at least 1 request
}

function checkAdvancedRateLimit(userId, apiType, endpoint = 'protected') {
    const now = Date.now();
    let config;
    
    // Determine configuration to use
    if (apiType && CONFIG.apiTypes[apiType]) {
        config = CONFIG.apiTypes[apiType];
    } else {
        config = CONFIG.defaultLimits[endpoint] || CONFIG.defaultLimits.protected;
    }
    
    const windowStart = now - config.timeWindow;
    const key = `${userId}:${apiType || endpoint}`;
    
    // Get or create request history
    if (!requestCounts.has(key)) {
        requestCounts.set(key, []);
    }
    
    const userRequests = requestCounts.get(key);
    const recentRequests = userRequests.filter(time => time > windowStart);
    
    // Get user profile and security analysis
    const userProfile = userBehaviorProfiles.get(userId);
    const securityAnalysis = detectSuspiciousActivity(userId, apiType);
    
    // Calculate effective limit
    const baseLimit = config.maxRequests;
    const effectiveLimit = calculateEffectiveLimit(baseLimit, userProfile, securityAnalysis);
    
    const isAllowed = recentRequests.length < effectiveLimit;
    const requestStartTime = now;
    
    // Update tracking
    updateUserBehaviorProfile(userId, apiType, isAllowed);
    
    if (isAllowed) {
        recentRequests.push(now);
        requestCounts.set(key, recentRequests);
        logSecurityEvent(userId, apiType, 'REQUEST_ALLOWED', { limit: effectiveLimit });
    } else {
        logSecurityEvent(userId, apiType, 'REQUEST_BLOCKED', {
            baseLimit,
            effectiveLimit,
            currentCount: recentRequests.length,
            trustLevel: userProfile?.trustLevel || 'new',
            securityFlags: securityAnalysis.factors
        });
    }
    
    // Log suspicious activity
    if (securityAnalysis.isSuspicious) {
        logSecurityEvent(userId, apiType, 'SUSPICIOUS_ACTIVITY_DETECTED', securityAnalysis.details);
    }
    
    return {
        allowed: isAllowed,
        remaining: Math.max(0, effectiveLimit - recentRequests.length),
        resetTime: recentRequests.length > 0 ? Math.max(...recentRequests) + config.timeWindow : now + config.timeWindow,
        config: config,
        limits: {
            base: baseLimit,
            effective: effectiveLimit,
            used: recentRequests.length
        },
        user: {
            trustLevel: userProfile?.trustLevel || 'new',
            behaviorScore: userProfile?.behaviorScore || 100,
            riskLevel: userProfile?.riskLevel || 'low',
            totalRequests: userProfile?.totalRequests || 0
        },
        security: securityAnalysis.isSuspicious ? {
            riskScore: securityAnalysis.riskScore,
            factors: securityAnalysis.factors,
            details: securityAnalysis.details
        } : null,
        performance: {
            processingTime: Date.now() - requestStartTime
        }
    };
}

// =====================================================
// EXPRESS MIDDLEWARE - HTTP Layer Integration
// =====================================================

function createAdvancedRateLimitMiddleware(endpoint) {
    return (req, res, next) => {
        const startTime = Date.now();
        const userId = req.headers['x-simulated-user'] || req.ip || req.connection.remoteAddress || 'anonymous';
        const apiType = req.headers['x-api-type'] || null;
        const riskLevel = req.headers['x-risk-level'] || 'low';
        const cost = req.headers['x-cost'] || 'low';
        
        // Perform rate limit check
        const result = checkAdvancedRateLimit(userId, apiType, endpoint);
        const processingTime = Date.now() - startTime;
        
        // Set comprehensive response headers
        const headers = {
            'X-Rate-Limit-Base-Limit': result.limits.base.toString(),
            'X-Rate-Limit-Effective-Limit': result.limits.effective.toString(),
            'X-Rate-Limit-Used': result.limits.used.toString(),
            'X-Rate-Limit-Remaining': result.remaining.toString(),
            'X-Rate-Limit-Reset': new Date(result.resetTime).toISOString(),
            'X-Rate-Limit-Window-Seconds': Math.floor(result.config.timeWindow / 1000).toString(),
            
            'X-User-Trust-Level': result.user.trustLevel,
            'X-User-Behavior-Score': Math.round(result.user.behaviorScore).toString(),
            'X-User-Risk-Level': result.user.riskLevel,
            'X-User-Total-Requests': result.user.totalRequests.toString(),
            
            'X-API-Type': apiType || 'general',
            'X-API-Risk-Level': riskLevel,
            'X-API-Cost-Level': cost,
            
            'X-Processing-Time-Ms': processingTime.toString(),
            'X-Server-Time': new Date().toISOString(),
            
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Headers': '*',
            'Access-Control-Expose-Headers': '*'
        };
        
        if (result.security) {
            headers['X-Security-Risk-Score'] = result.security.riskScore.toString();
            headers['X-Security-Factors'] = result.security.factors.join(',');
            headers['X-Security-Alert'] = 'true';
        }
        
        res.set(headers);
        
        if (!result.allowed) {
            const waitTime = Math.ceil((result.resetTime - Date.now()) / 1000);
            
            log(`Rate limit exceeded: ${userId.substr(0,8)} on ${apiType || endpoint} (${result.limits.used}/${result.limits.effective}) - Trust: ${result.user.trustLevel}`, 'rate_limit');
            
            return res.status(429).json({
                error: 'Too Many Requests',
                message: `Rate limit exceeded for ${apiType || endpoint}${result.security ? '. Security restrictions applied due to suspicious activity.' : '.'}`,
                details: {
                    endpoint: apiType || endpoint,
                    limits: {
                        base: result.limits.base,
                        effective: result.limits.effective,
                        used: result.limits.used,
                        remaining: result.remaining
                    },
                    timing: {
                        windowSeconds: Math.floor(result.config.timeWindow / 1000),
                        retryAfterSeconds: waitTime,
                        resetTime: new Date(result.resetTime).toISOString()
                    },
                    user: {
                        trustLevel: result.user.trustLevel,
                        behaviorScore: result.user.behaviorScore,
                        riskLevel: result.user.riskLevel
                    },
                    security: result.security || undefined
                },
                recommendations: generateRecommendations(result)
            });
        }
        
        log(`Request allowed: ${userId.substr(0,8)} ${req.method} ${req.path} (${apiType || endpoint}) - Trust: ${result.user.trustLevel}, Score: ${Math.round(result.user.behaviorScore)}`, 'success');
        next();
    };
}

function generateRecommendations(result) {
    const recommendations = [];
    
    if (result.user.trustLevel === 'suspicious' || result.user.trustLevel === 'blocked') {
        recommendations.push('Reduce request frequency to improve your trust score');
    }
    
    if (result.security) {
        if (result.security.factors.includes('rapid_fire')) {
            recommendations.push('Slow down your request rate to avoid being flagged as suspicious');
        }
        if (result.security.factors.includes('diverse_api_abuse')) {
            recommendations.push('Focus on using fewer different API endpoints');
        }
        if (result.security.factors.includes('critical_api_abuse')) {
            recommendations.push('Reduce usage of critical API endpoints');
        }
        if (result.security.factors.includes('high_risk_api_abuse')) {
            recommendations.push('Limit high-risk API calls to necessary operations only');
        }
        if (result.security.factors.includes('auth_brute_force')) {
            recommendations.push('Too many failed authentication attempts detected. Please verify your credentials');
        }
        if (result.security.factors.includes('unusual_hours')) {
            recommendations.push('Unusual activity pattern detected during off-peak hours');
        }
    }
    
    if (result.limits.used >= result.limits.effective * 0.8) {
        recommendations.push(`You have used ${result.limits.used} of ${result.limits.effective} requests. Consider spacing out your requests`);
    }
    
    if (result.user.behaviorScore < 50) {
        recommendations.push('Your behavior score is low. Consistent legitimate usage will improve it over time');
    }
    
    if (recommendations.length === 0) {
        recommendations.push('Continue using the API responsibly to maintain your good standing');
    }
    
    return recommendations;
}

// =====================================================
// CLEANUP & MAINTENANCE - Memory Management
// =====================================================

function cleanupOldData() {
    const now = Date.now();
    const maxAge = 24 * 60 * 60 * 1000; // 24 hours
    let cleanedRequests = 0;
    let cleanedEvents = 0;
    let cleanedProfiles = 0;
    
    // Clean up old request counts
    for (const [key, timestamps] of requestCounts.entries()) {
        const filtered = timestamps.filter(time => time > now - maxAge);
        if (filtered.length === 0) {
            requestCounts.delete(key);
            cleanedRequests++;
        } else if (filtered.length < timestamps.length) {
            requestCounts.set(key, filtered);
        }
    }
    
    // Clean up old security events
    for (const [userId, events] of securityEvents.entries()) {
        const filtered = events.filter(event => event.timestamp > now - maxAge);
        if (filtered.length === 0) {
            securityEvents.delete(userId);
            cleanedEvents++;
        } else if (filtered.length < events.length) {
            securityEvents.set(userId, filtered);
        }
    }
    
    // Clean up inactive user profiles
    for (const [userId, profile] of userBehaviorProfiles.entries()) {
        if (profile.lastActivity < now - maxAge * 7) { // 7 days of inactivity
            userBehaviorProfiles.delete(userId);
            cleanedProfiles++;
        }
    }
    
    // Keep memory under control
    if (userBehaviorProfiles.size > CONFIG.server.maxUsersInMemory) {
        const sortedProfiles = Array.from(userBehaviorProfiles.entries())
            .sort((a, b) => a[1].lastActivity - b[1].lastActivity);
        
        const toRemove = sortedProfiles.slice(0, Math.floor(CONFIG.server.maxUsersInMemory * 0.2));
        for (const [userId] of toRemove) {
            userBehaviorProfiles.delete(userId);
            cleanedProfiles++;
        }
    }
    
    if (cleanedRequests > 0 || cleanedEvents > 0 || cleanedProfiles > 0) {
        log(`Cleanup completed: ${cleanedRequests} request records, ${cleanedEvents} security events, ${cleanedProfiles} user profiles removed`, 'cleanup');
    }
}

// =====================================================
// API ROUTES - Express Endpoints
// =====================================================

// Middleware
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// CORS handling
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Headers', '*');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    if (req.method === 'OPTIONS') {
        return res.sendStatus(200);
    }
    next();
});

// Main API endpoints with rate limiting
app.get('/api/protected', createAdvancedRateLimitMiddleware('protected'), (req, res) => {
    res.json({
        success: true,
        message: 'Protected resource accessed successfully',
        timestamp: new Date().toISOString(),
        user: req.headers['x-simulated-user'] || 'anonymous'
    });
});

app.post('/api/upload', createAdvancedRateLimitMiddleware('upload'), (req, res) => {
    res.json({
        success: true,
        message: 'Upload endpoint accessed successfully',
        timestamp: new Date().toISOString()
    });
});

app.get('/api/social', createAdvancedRateLimitMiddleware('social'), (req, res) => {
    res.json({
        success: true,
        message: 'Social API accessed successfully',
        timestamp: new Date().toISOString()
    });
});

app.get('/api/search', createAdvancedRateLimitMiddleware('search'), (req, res) => {
    res.json({
        success: true,
        message: 'Search API accessed successfully',
        results: [],
        timestamp: new Date().toISOString()
    });
});

// Admin endpoints
app.get('/admin/stats', (req, res) => {
    const uptime = Date.now() - systemStats.startTime;
    const memoryUsage = process.memoryUsage();
    
    res.json({
        system: {
            uptime: Math.floor(uptime / 1000),
            uptimeHuman: formatUptime(uptime),
            memory: {
                heapUsed: Math.floor(memoryUsage.heapUsed / 1024 / 1024) + ' MB',
                heapTotal: Math.floor(memoryUsage.heapTotal / 1024 / 1024) + ' MB',
                rss: Math.floor(memoryUsage.rss / 1024 / 1024) + ' MB'
            }
        },
        statistics: {
            totalRequests: systemStats.totalRequests,
            totalBlocked: systemStats.totalBlocked,
            blockRate: systemStats.totalRequests > 0 
                ? ((systemStats.totalBlocked / systemStats.totalRequests) * 100).toFixed(2) + '%'
                : '0%',
            totalUsers: systemStats.totalUsers,
            securityAlerts: systemStats.securityAlerts,
            averageRequestsPerUser: systemStats.totalUsers > 0 
                ? Math.floor(systemStats.totalRequests / systemStats.totalUsers)
                : 0
        },
        storage: {
            requestCounts: requestCounts.size,
            securityEvents: securityEvents.size,
            userProfiles: userBehaviorProfiles.size
        },
        configuration: {
            enabledFeatures: {
                detailedLogging: CONFIG.server.enableDetailedLogging,
                securityFeatures: CONFIG.server.enableSecurityFeatures,
                analytics: CONFIG.server.enableAnalytics,
                behaviorTracking: CONFIG.server.enableBehaviorTracking
            },
            apiTypesConfigured: Object.keys(CONFIG.apiTypes).length,
            cleanupInterval: CONFIG.server.cleanupIntervalMinutes + ' minutes'
        }
    });
});

app.get('/admin/users', (req, res) => {
    const users = Array.from(userBehaviorProfiles.values())
        .sort((a, b) => b.totalRequests - a.totalRequests)
        .slice(0, 100)
        .map(profile => ({
            userId: profile.userId.substr(0, 8) + '...',
            trustLevel: profile.trustLevel,
            behaviorScore: Math.round(profile.behaviorScore),
            riskLevel: profile.riskLevel,
            totalRequests: profile.totalRequests,
            blockedRequests: profile.blockedRequests,
            blockRate: profile.totalRequests > 0 
                ? ((profile.blockedRequests / profile.totalRequests) * 100).toFixed(1) + '%'
                : '0%',
            firstSeen: new Date(profile.firstSeen).toISOString(),
            lastSeen: new Date(profile.lastSeen).toISOString(),
            apiTypesUsed: Object.keys(profile.apiTypeUsage).length,
            flags: Object.entries(profile.flags).filter(([k, v]) => v).map(([k]) => k)
        }));
    
    res.json({
        count: users.length,
        totalTracked: userBehaviorProfiles.size,
        users: users
    });
});

app.get('/admin/api-types', (req, res) => {
    const apiTypes = Object.entries(CONFIG.apiTypes).map(([name, config]) => ({
        name,
        ...config,
        timeWindowMinutes: Math.floor(config.timeWindow / 60000)
    }));
    
    res.json({
        count: apiTypes.length,
        apiTypes: apiTypes
    });
});

app.delete('/admin/reset/:userId', (req, res) => {
    const { userId } = req.params;
    
    // Reset specific user
    const keysToDelete = [];
    for (const key of requestCounts.keys()) {
        if (key.startsWith(userId)) {
            keysToDelete.push(key);
        }
    }
    keysToDelete.forEach(key => requestCounts.delete(key));
    securityEvents.delete(userId);
    userBehaviorProfiles.delete(userId);
    
    log(`Reset data for user: ${userId.substr(0,8)}`, 'admin');
    res.json({
        success: true,
        message: `Reset complete for user ${userId.substr(0,8)}`,
        deleted: {
            requestKeys: keysToDelete.length,
            securityEvents: 1,
            profile: 1
        }
    });
});

app.delete('/admin/reset', (req, res) => {
    // Reset all data
    const previousCounts = {
        requests: requestCounts.size,
        events: securityEvents.size,
        profiles: userBehaviorProfiles.size
    };
    
    requestCounts.clear();
    securityEvents.clear();
    userBehaviorProfiles.clear();
    
    // Reset system stats
    systemStats.totalRequests = 0;
    systemStats.totalBlocked = 0;
    systemStats.totalUsers = 0;
    systemStats.securityAlerts = 0;
    
    log('Reset all rate limiting data', 'admin');
    res.json({
        success: true,
        message: 'All rate limiting data reset',
        deleted: previousCounts
    });
});

// Health check endpoint
app.get('/health', (req, res) => {
    res.json({
        status: 'healthy',
        timestamp: new Date().toISOString(),
        uptime: Math.floor((Date.now() - systemStats.startTime) / 1000),
        version: '2.0.0'
    });
});

// Serve the dashboard
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// =====================================================
// UTILITY FUNCTIONS
// =====================================================

function formatUptime(ms) {
    const seconds = Math.floor(ms / 1000);
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    const days = Math.floor(hours / 24);
    
    if (days > 0) return `${days}d ${hours % 24}h ${minutes % 60}m`;
    if (hours > 0) return `${hours}h ${minutes % 60}m ${seconds % 60}s`;
    if (minutes > 0) return `${minutes}m ${seconds % 60}s`;
    return `${seconds}s`;
}

// =====================================================
// SERVER INITIALIZATION
// =====================================================

// Set up periodic cleanup
setInterval(cleanupOldData, CONFIG.server.cleanupIntervalMinutes * 60 * 1000);

// Start the server
const server = app.listen(CONFIG.server.port, () => {
    console.log('\n' + '='.repeat(60));
    log(`Advanced Rate Limiter Server v2.0.0`, 'startup');
    log(`Server running on http://localhost:${CONFIG.server.port}`, 'startup');
    console.log('='.repeat(60));
    
    log(`Features enabled:`, 'startup');
    log(`  ✓ Detailed Logging: ${CONFIG.server.enableDetailedLogging}`, 'info');
    log(`  ✓ Security Features: ${CONFIG.server.enableSecurityFeatures}`, 'info');
    log(`  ✓ Analytics: ${CONFIG.server.enableAnalytics}`, 'info');
    log(`  ✓ Behavior Tracking: ${CONFIG.server.enableBehaviorTracking}`, 'info');
    
    log(`Configuration:`, 'startup');
    log(`  • ${Object.keys(CONFIG.apiTypes).length} API types configured`, 'info');
    log(`  • Cleanup interval: ${CONFIG.server.cleanupIntervalMinutes} minutes`, 'info');
    log(`  • Max users in memory: ${CONFIG.server.maxUsersInMemory}`, 'info');
    log(`  • Max events per user: ${CONFIG.server.maxEventsPerUser}`, 'info');
    
    console.log('='.repeat(60));
    log('Server is ready to accept requests!', 'startup');
    console.log('='.repeat(60) + '\n');
});

// Graceful shutdown
process.on('SIGTERM', () => {
    log('SIGTERM received, shutting down gracefully...', 'warning');
    server.close(() => {
        log('Server closed', 'info');
        process.exit(0);
    });
});

process.on('SIGINT', () => {
    log('SIGINT received, shutting down gracefully...', 'warning');
    server.close(() => {
        log('Server closed', 'info');
        process.exit(0);
    });
});

module.exports = { app, checkAdvancedRateLimit, CONFIG };