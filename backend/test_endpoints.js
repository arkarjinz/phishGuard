#!/usr/bin/env node

/**
 * PhishGuard API Endpoint Tester
 * Tests all endpoints one by one with Node.js
 */

const axios = require('axios');
const FormData = require('form-data');
const fs = require('fs');
const path = require('path');

// Configuration
const BASE_URL = 'http://localhost:8000';
const TEST_TOKEN = 'test_token_123';

// Colors for console output
const colors = {
    reset: '\x1b[0m',
    bright: '\x1b[1m',
    red: '\x1b[31m',
    green: '\x1b[32m',
    yellow: '\x1b[33m',
    blue: '\x1b[34m',
    magenta: '\x1b[35m',
    cyan: '\x1b[36m'
};

// Test results tracking
let testResults = {
    passed: 0,
    failed: 0,
    total: 0
};

// Utility functions
function log(message, color = 'reset') {
    console.log(`${colors[color]}${message}${colors.reset}`);
}

function logTest(name, success, details = '') {
    testResults.total++;
    if (success) {
        testResults.passed++;
        log(`✅ ${name} - PASSED`, 'green');
    } else {
        testResults.failed++;
        log(`❌ ${name} - FAILED`, 'red');
    }
    if (details) {
        log(`   ${details}`, 'yellow');
    }
}

function logSection(title) {
    console.log('\n' + '='.repeat(60));
    log(`🧪 ${title}`, 'cyan');
    console.log('='.repeat(60));
}

// HTTP client with authentication
const apiClient = axios.create({
    baseURL: BASE_URL,
    timeout: 30000,
    headers: {
        'Authorization': `Bearer ${TEST_TOKEN}`,
        'Content-Type': 'application/json'
    }
});

// Test functions
async function testBasicEndpoints() {
    logSection('Basic Endpoints');
    
    try {
        // Test root endpoint
        const rootResponse = await apiClient.get('/');
        logTest('GET /', rootResponse.status === 200, `Status: ${rootResponse.status}`);
        console.log('   Response:', JSON.stringify(rootResponse.data, null, 2));
    } catch (error) {
        logTest('GET /', false, error.message);
    }
    
    try {
        // Test health endpoint
        const healthResponse = await apiClient.get('/health');
        logTest('GET /health', healthResponse.status === 200, `Status: ${healthResponse.status}`);
        console.log('   Response:', JSON.stringify(healthResponse.data, null, 2));
    } catch (error) {
        logTest('GET /health', false, error.message);
    }
    
    try {
        // Test tools info endpoint
        const toolsResponse = await apiClient.get('/tools/info');
        logTest('GET /tools/info', toolsResponse.status === 200, `Status: ${toolsResponse.status}`);
        console.log('   Response:', JSON.stringify(toolsResponse.data, null, 2));
    } catch (error) {
        logTest('GET /tools/info', false, error.message);
    }
}

async function testAIChanEndpoints() {
    logSection('AI-chan Endpoints');
    
    try {
        // Test AI-chan greeting
        const greetingResponse = await apiClient.get('/ai-chan/greeting');
        logTest('GET /ai-chan/greeting', greetingResponse.status === 200, `Status: ${greetingResponse.status}`);
        console.log('   Response:', JSON.stringify(greetingResponse.data, null, 2));
    } catch (error) {
        logTest('GET /ai-chan/greeting', false, error.message);
    }
    
    try {
        // Test AI-chan chat
        const chatRequest = {
            message: "Hello AI-chan! Can you help me check if this URL is safe: https://example.com",
            context: "User is asking about URL safety",
            character: "ai_chan"
        };
        const chatResponse = await apiClient.post('/ai-chan/chat', chatRequest);
        logTest('POST /ai-chan/chat', chatResponse.status === 200, `Status: ${chatResponse.status}`);
        console.log('   Response:', JSON.stringify(chatResponse.data, null, 2));
    } catch (error) {
        logTest('POST /ai-chan/chat', false, error.message);
    }
    
    try {
        // Test AI-chan streaming chat
        const streamRequest = {
            message: "Tell me about phishing detection",
            context: "Educational request",
            character: "ai_chan"
        };
        const streamResponse = await apiClient.post('/ai-chan/chat/stream', streamRequest, {
            responseType: 'stream'
        });
        logTest('POST /ai-chan/chat/stream', streamResponse.status === 200, `Status: ${streamResponse.status}`);
        console.log('   Streaming response received');
    } catch (error) {
        logTest('POST /ai-chan/chat/stream', false, error.message);
    }
}

async function testHaruEndpoints() {
    logSection('Haru Endpoints');
    
    try {
        // Test Haru greeting
        const greetingResponse = await apiClient.get('/haru/greeting');
        logTest('GET /haru/greeting', greetingResponse.status === 200, `Status: ${greetingResponse.status}`);
        console.log('   Response:', JSON.stringify(greetingResponse.data, null, 2));
    } catch (error) {
        logTest('GET /haru/greeting', false, error.message);
    }
    
    try {
        // Test Haru guidance
        const guidanceRequest = {
            topic: "phishing_recovery",
            user_context: "I think I clicked on a suspicious link",
            urgency_level: "medium"
        };
        const guidanceResponse = await apiClient.post('/haru/guidance', guidanceRequest);
        logTest('POST /haru/guidance', guidanceResponse.status === 200, `Status: ${guidanceResponse.status}`);
        console.log('   Response:', JSON.stringify(guidanceResponse.data, null, 2));
    } catch (error) {
        logTest('POST /haru/guidance', false, error.message);
    }
    
    try {
        // Test Haru streaming guidance
        const streamRequest = {
            topic: "password_security",
            user_context: "I need to improve my password security",
            urgency_level: "low"
        };
        const streamResponse = await apiClient.post('/haru/guidance/stream', streamRequest, {
            responseType: 'stream'
        });
        logTest('POST /haru/guidance/stream', streamResponse.status === 200, `Status: ${streamResponse.status}`);
        console.log('   Streaming response received');
    } catch (error) {
        logTest('POST /haru/guidance/stream', false, error.message);
    }
}

async function testAnalysisTools() {
    logSection('Analysis Tools');
    
    try {
        // Test email analyzer
        const emailRequest = {
            email_content: "Dear user, your account has been suspended. Click here to verify: http://suspicious-site.com",
            email_headers: "From: support@fake-bank.com\nSubject: Urgent: Account Suspension"
        };
        const emailResponse = await apiClient.post('/tools/email-analyzer', emailRequest);
        logTest('POST /tools/email-analyzer', emailResponse.status === 200, `Status: ${emailResponse.status}`);
        console.log('   Response:', JSON.stringify(emailResponse.data, null, 2));
    } catch (error) {
        logTest('POST /tools/email-analyzer', false, error.message);
    }
    
    try {
        // Test geographic analyzer
        const geoRequest = {
            ip_address: "8.8.8.8",
            context: "Testing geographic analysis"
        };
        const geoResponse = await apiClient.post('/tools/geographic-analyzer', geoRequest);
        logTest('POST /tools/geographic-analyzer', geoResponse.status === 200, `Status: ${geoResponse.status}`);
        console.log('   Response:', JSON.stringify(geoResponse.data, null, 2));
    } catch (error) {
        logTest('POST /tools/geographic-analyzer', false, error.message);
    }
    
    try {
        // Test predictive analyzer
        const predRequest = {
            url: "https://example.com",
            historical_data: {
                similar_urls: ["https://example.org", "https://example.net"],
                threat_patterns: ["suspicious_redirect", "fake_login"]
            }
        };
        const predResponse = await apiClient.post('/tools/predictive-analyzer', predRequest);
        logTest('POST /tools/predictive-analyzer', predResponse.status === 200, `Status: ${predResponse.status}`);
        console.log('   Response:', JSON.stringify(predResponse.data, null, 2));
    } catch (error) {
        logTest('POST /tools/predictive-analyzer', false, error.message);
    }
}

async function testVirusTotalEndpoints() {
    logSection('VirusTotal Endpoints');
    
    try {
        // Test VirusTotal URL analysis
        const vtUrlRequest = {
            url: "https://example.com",
            include_geographic: true,
            include_predictive: true
        };
        const vtUrlResponse = await apiClient.post('/tools/virustotal-url', vtUrlRequest);
        logTest('POST /tools/virustotal-url', vtUrlResponse.status === 200, `Status: ${vtUrlResponse.status}`);
        console.log('   Response:', JSON.stringify(vtUrlResponse.data, null, 2));
    } catch (error) {
        logTest('POST /tools/virustotal-url', false, error.message);
    }
    
    try {
        // Test VirusTotal domain analysis
        const vtDomainRequest = {
            domain: "example.com",
            include_geographic: true,
            include_predictive: true
        };
        const vtDomainResponse = await apiClient.post('/tools/virustotal-domain', vtDomainRequest);
        logTest('POST /tools/virustotal-domain', vtDomainResponse.status === 200, `Status: ${vtDomainResponse.status}`);
        console.log('   Response:', JSON.stringify(vtDomainResponse.data, null, 2));
    } catch (error) {
        logTest('POST /tools/virustotal-domain', false, error.message);
    }
    
    try {
        // Test VirusTotal IP analysis
        const vtIpRequest = {
            ip_address: "8.8.8.8",
            include_geographic: true,
            include_predictive: true
        };
        const vtIpResponse = await apiClient.post('/tools/virustotal-ip', vtIpRequest);
        logTest('POST /tools/virustotal-ip', vtIpResponse.status === 200, `Status: ${vtIpResponse.status}`);
        console.log('   Response:', JSON.stringify(vtIpResponse.data, null, 2));
    } catch (error) {
        logTest('POST /tools/virustotal-ip', false, error.message);
    }
    
    try {
        // Test VirusTotal comprehensive analysis
        const vtCompRequest = {
            target: "example.com",
            analysis_type: "domain",
            include_geographic: true,
            include_predictive: true,
            include_virustotal: true
        };
        const vtCompResponse = await apiClient.post('/tools/virustotal-comprehensive', vtCompRequest);
        logTest('POST /tools/virustotal-comprehensive', vtCompResponse.status === 200, `Status: ${vtCompResponse.status}`);
        console.log('   Response:', JSON.stringify(vtCompResponse.data, null, 2));
    } catch (error) {
        logTest('POST /tools/virustotal-comprehensive', false, error.message);
    }
}

async function testFileUpload() {
    logSection('File Upload Endpoints');
    
    try {
        // Create a test file
        const testContent = "This is a test file for upload testing";
        const testFilePath = path.join(__dirname, 'test_file.txt');
        fs.writeFileSync(testFilePath, testContent);
        
        // Test file upload
        const formData = new FormData();
        formData.append('file', fs.createReadStream(testFilePath));
        formData.append('context', 'Test file upload');
        
        const uploadResponse = await apiClient.post('/upload/file', formData, {
            headers: {
                ...formData.getHeaders(),
                'Authorization': `Bearer ${TEST_TOKEN}`
            }
        });
        logTest('POST /upload/file', uploadResponse.status === 200, `Status: ${uploadResponse.status}`);
        console.log('   Response:', JSON.stringify(uploadResponse.data, null, 2));
        
        // Clean up test file
        fs.unlinkSync(testFilePath);
    } catch (error) {
        logTest('POST /upload/file', false, error.message);
    }
}

async function testLegacyEndpoints() {
    logSection('Legacy Endpoints');
    
    try {
        // Test legacy VirusTotal URL endpoint
        const legacyVtRequest = {
            url: "https://example.com"
        };
        const legacyVtResponse = await apiClient.post('/virustotal/url', legacyVtRequest);
        logTest('POST /virustotal/url', legacyVtResponse.status === 200, `Status: ${legacyVtResponse.status}`);
        console.log('   Response:', JSON.stringify(legacyVtResponse.data, null, 2));
    } catch (error) {
        logTest('POST /virustotal/url', false, error.message);
    }
    
    try {
        // Test streaming test HTML endpoint
        const htmlResponse = await apiClient.get('/streaming_test.html');
        logTest('GET /streaming_test.html', htmlResponse.status === 200, `Status: ${htmlResponse.status}`);
        console.log('   HTML response received');
    } catch (error) {
        logTest('GET /streaming_test.html', false, error.message);
    }
}

async function testErrorHandling() {
    logSection('Error Handling');
    
    try {
        // Test invalid endpoint
        const invalidResponse = await apiClient.get('/invalid-endpoint');
        logTest('GET /invalid-endpoint', false, 'Should have returned 404');
    } catch (error) {
        if (error.response && error.response.status === 404) {
            logTest('GET /invalid-endpoint', true, 'Correctly returned 404');
        } else {
            logTest('GET /invalid-endpoint', false, error.message);
        }
    }
    
    try {
        // Test invalid request body
        const invalidRequest = {
            invalid_field: "This should cause an error"
        };
        const invalidBodyResponse = await apiClient.post('/ai-chan/chat', invalidRequest);
        logTest('POST /ai-chan/chat (invalid body)', false, 'Should have returned validation error');
    } catch (error) {
        if (error.response && (error.response.status === 422 || error.response.status === 400)) {
            logTest('POST /ai-chan/chat (invalid body)', true, 'Correctly returned validation error');
        } else {
            logTest('POST /ai-chan/chat (invalid body)', false, error.message);
        }
    }
}

// Main test runner
async function runAllTests() {
    log('🚀 Starting PhishGuard API Endpoint Tests', 'bright');
    log(`📍 Testing server at: ${BASE_URL}`, 'blue');
    log(`🔑 Using test token: ${TEST_TOKEN}`, 'blue');
    
    try {
        await testBasicEndpoints();
        await testAIChanEndpoints();
        await testHaruEndpoints();
        await testAnalysisTools();
        await testVirusTotalEndpoints();
        await testFileUpload();
        await testLegacyEndpoints();
        await testErrorHandling();
        
        // Summary
        logSection('Test Summary');
        log(`📊 Total Tests: ${testResults.total}`, 'bright');
        log(`✅ Passed: ${testResults.passed}`, 'green');
        log(`❌ Failed: ${testResults.failed}`, 'red');
        log(`📈 Success Rate: ${((testResults.passed / testResults.total) * 100).toFixed(1)}%`, 'cyan');
        
        if (testResults.failed === 0) {
            log('🎉 All tests passed!', 'green');
        } else {
            log('⚠️  Some tests failed. Check the output above for details.', 'yellow');
        }
        
    } catch (error) {
        log(`💥 Test runner error: ${error.message}`, 'red');
    }
}

// Run tests if this file is executed directly
if (require.main === module) {
    runAllTests().catch(console.error);
}

module.exports = {
    runAllTests,
    testResults
};