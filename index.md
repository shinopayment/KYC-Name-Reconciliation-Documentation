# KYC Name Reconciliation API Documentation

**Version:** 1.0  
**Last Updated:** November 13, 2025

---

## Table of Contents

1. [Introduction](#introduction)
2. [Authentication](#authentication)
3. [Encryption & Security](#encryption--security)
4. [Request/Response Format](#requestresponse-format)
5. [API Endpoints](#api-endpoints)
   - [Create Name Reconciliation Order](#1-create-name-reconciliation-order)
   - [Requery Name Reconciliation Status](#2-requery-name-reconciliation-status)
6. [Status Codes](#status-codes)
7. [Error Handling](#error-handling)
8. [Webhooks/Callbacks](#webhookscallbacks)
9. [Code Examples](#code-examples)
10. [Support](#support)

---

## Introduction

The KYC Name Reconciliation API enables merchants to verify bank account holder names against provided customer information. This service performs automated name matching and returns a similarity score to help prevent fraud and ensure compliance with Know Your Customer (KYC) regulations.

**Key Features:**
- Real-time bank account name verification
- Automated similarity scoring
- Asynchronous processing with callback notifications
- Support for multiple banks and currencies
- Comprehensive status tracking and requery capabilities

---

## Authentication

All API requests require authentication using encrypted request models. Contact your account manager to obtain:
- **Merchant Code:** Your unique merchant identifier
- **AES Key:** 256-bit key used for AES encryption (used as both key and IV)
- **RSA Key Pair:** Your private key for signing, OptimusPay's public key for verification
- **API Endpoint URL:** Your dedicated API base URL

### Security Requirements

- All requests must be encrypted using AES-256-CBC encryption
- All requests must be signed using RSA-SHA1 signature
- HTTPS protocol is mandatory for all API calls
- Request encryption and signature ensure data privacy, integrity, and authenticity

---

## Encryption & Security

### Overview

**IP Whitelist**
To integrate OptimusPay API, kindly provide server outgoing IP to BAT Tech team for whitelisting purpose.

OptimusPay Staging IP: 20.48.112.89
OptimusPay Production IP: 13.78.60.236

**Domain**
OptimusPay Development Domain: `https://optimuspay-mapi.devgambit.net/APIM`
OptimusPay Staging Domain: `https://mapi.optimuspay88.com/APIM`
OptimusPay Production Domain: `https://mapi.optimuspay168.com/APIM`

**OptimusPay uses a dual-layer security approach:**
1. **AES-256-CBC Encryption:** Protects data confidentiality
2. **RSA-SHA1 Digital Signature:** Ensures data integrity and authenticity

### Encryption Process (Merchant Side)

To send a request to OptimusPay API, follow these steps:

#### Step 1: Prepare Your JSON Payload

```json
{
  "MerchantReferenceId": "ORDER-2025-001",
  "MerchantCode": "MERCHANT001",
  "CurrencyCode": "THB",
  "BankCode": "KBANK",
  "BankAccountNumber": "1234567890",
  "BankAccountName": "John Smith",
  "NotifyUrl": "https://yoursite.com/webhook/kyc",
  "CreatedBy": "Compliance"
}
```

#### Step 2: Encrypt the JSON  data and generate a signature model

**C# Example:**
```csharp

public class PostModel
{
    public string MerchantCode { get; set; }
    public string Data { get; set; }
    public string Signature { get; set; }
    public int Version { get; set; }
}

public static string GenerateSignature_SHA1(string original, string PrivateKey)
{
	Lazy<ISigner> _signer = new Lazy<ISigner>(() =>
	{
		RsaDigestSigner signer = new RsaDigestSigner(new Sha1Digest());
		byte[] keyInfoprivateByte = Convert.FromBase64String(PrivateKey);
		AsymmetricKeyParameter keyParameter = PrivateKeyFactory.CreateKey(keyInfoprivateByte);
		signer.Init(true, keyParameter);
		return signer;
	});
	var buf = Encoding.UTF8.GetBytes(original);
	_signer.Value.BlockUpdate(buf, 0, buf.Length);
	byte[] block = _signer.Value.GenerateSignature();
	return Convert.ToBase64String(block);
}

public static string EncryptRandomIV(string plainText, string passwordHash, string saltKey)
{
    using (var aes = new AesCryptoServiceProvider()
    {
        Key = new Rfc2898DeriveBytes(passwordHash, Encoding.UTF8.GetBytes(saltKey)).GetBytes(256 / 8),
        Mode = CipherMode.CBC,
        Padding = PaddingMode.PKCS7
    })
    {
        var input = Encoding.UTF8.GetBytes(plainText);
        aes.GenerateIV();
        var iv = aes.IV;
        using (var encrypter = aes.CreateEncryptor(aes.Key, iv))
        using (var cipherStream = new MemoryStream())
        {
            using (var tCryptoStream = new CryptoStream(cipherStream, encrypter, CryptoStreamMode.Write))
            using (var tBinaryWriter = new BinaryWriter(tCryptoStream))
            {
                //Prepend IV to data
                //tBinaryWriter.Write(iv); This is the original broken code, it encrypts the iv
                cipherStream.Write(iv);  //Write iv to the plain stream (not tested though)
                tBinaryWriter.Write(input);
                tCryptoStream.FlushFinalBlock();
            }
            return Convert.ToBase64String(cipherStream.ToArray());
        }
    }
}

public PostModel GenerateSignatureModel(object requestModel,string merchantCode, string merchantPrivateKey, string aeskey)
{
	string jsonData = Newtonsoft.Json.JsonConvert.SerializeObject(requestModel);
	string signature = RSAUtility.GenerateSignature_SHA1(jsonData, merchantPrivateKey);
	var clientRequestModel = new PostModel();
	clientRequestModel.MerchantCode = merchantCode;		
	clientRequestModel.Data = AESUtility.EncryptRandomIV(jsonData, aeskey, aeskey);
	clientRequestModel.Signature = signature;
	return clientRequestModel;
}

// Usage
public class APIRequestModel
{
	[Required]
	public string MerchantCode { get; set; }
	[Required]
	public string Data { get; set; }
    public string Signature { get; set; }
	public int Version { get; set; } = 0;
}

var request = GenerateSignatureModel(data, merchantCode, privateKey, info.AESkey);
APIRequestModel requestModel = new APIRequestModel
{
    MerchantCode = merchantCode,
    Data = request.Data,
    Signature = request.Signature,
};


```

#### Step 3: Construct Final Request

Combine the encrypted data and signature into the request model:

```json
{
  "MerchantCode": "MERCHANT001",
  "Data": "base64_encrypted_data_here_generated_from_GenerateSignatureModel",
  "Signature": "base64_signature_here_generated_from_GenerateSignatureModel",
  "Version": 0
}
```

**Complete C# Example:**
```csharp


// Create encrypted request
var requestPayload = new
{
    MerchantReferenceId = "ORDER-2025-001",
    MerchantCode = "MERCHANT001",
    CurrencyCode = "THB",
    BankCode = "KBANK",
    BankAccountNumber = "1234567890",
    BankAccountName = "John Smith",
    NotifyUrl = "https://yoursite.com/webhook/kyc",
    CreatedBy = "Compliance"
};

// Step 1: Convert to JSON
string jsonPayload = JsonConvert.SerializeObject(requestPayload);

// Step 2: Encrypt the request
var request = GenerateSignatureModel(data, merchantCode, privateKey, info.AESkey);

// Step 3: Create final request
var apiRequest = new APIRequestModel
{
    MerchantCode = "MERCHANT001",
    Data = request.Data,
    Signature = request.Signature,
    version = 0
};

// Send to API
string requestJson = JsonConvert.SerializeObject(apiRequest);
var content = new StringContent(requestJson, Encoding.UTF8, "application/json");
var response = await httpClient.PostAsync(apiEndpoint, content);
```

### Decryption Process (OptimusPay Side)

When OptimusPay receives your request, it performs the following validation:

1. **Retrieve Merchant Keys:** Fetch AES key and RSA public key using MerchantCode
2. **Decrypt Data:** Decrypt the `Data` field using AES-256-CBC with merchant's AES key
3. **Verify Signature:** Verify the `Signature` against decrypted data using merchant's RSA public key
4. **Process Request:** If both decryption and signature verification succeed, process the request

**Verification Logic (Reference):**
```csharp
// OptimusPay's decryption process (for reference only)
public static string DecryptAndVerify(APIRequestModel request, MerchantInfo merchantInfo)
{
    // Step 1: Decrypt data with AES
    string decryptedData = AESUtility.DecryptRandomIV(
        request.Data, 
        merchantInfo.AESkey, 
        merchantInfo.AESkey  // Using same key as IV
    );
    
    // Step 2: Verify signature with RSA
    bool isValid = RSAUtility.VerifySignature_SHA1(
        request.Signature, 
        decryptedData, 
        merchantInfo.MerchantPublicKey
    );
    
    if (isValid)
    {
        return decryptedData; // Returns decrypted JSON
    }
    else
    {
        throw new SecurityException("Signature verification failed");
    }
}
```

### Security Best Practices

1. **Key Management:**
   - Store AES keys and private keys securely (use environment variables or key vaults)
   - Never hardcode keys in source code
   - Never commit keys to version control

2. **Signature Verification:**
   - Always verify signatures on callbacks from OptimusPay
   - Reject requests with invalid signatures immediately
   - Log signature verification failures for security monitoring

3. **HTTPS Only:**
   - Always use HTTPS endpoints
   - Validate SSL certificates
   - Implement certificate pinning for production environments

4. **Error Handling:**
   - Do not expose encryption/decryption errors to end users
   - Log encryption failures securely without exposing sensitive data
   - Implement proper error handling for key rotation scenarios

### Common Encryption Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| "Invalid Model Data." | Wrong request parameteres | Verify you are passing the correct parameters to our endpoint |
| "Authentication Error." | Wrong private key or data mismatch | Ensure you're signing the exact encrypted data string |
| "Invalid Request" | General error | Kindly contact with OptimusPay developers to assist on this issue |

---

## Request/Response Format

### Request Structure

All API requests follow this encrypted format:

```json
{
  "MerchantCode": "MERCHANT001",
  "Data": "base64_encoded_encrypted_json_payload",
  "Signature": "base64_encoded_rsa_signature"
}
```

**Field Descriptions:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `MerchantCode` | string | Yes | Your unique merchant identifier |
| `Data` | string | Yes | Base64-encoded AES-encrypted JSON payload |
| `Signature` | string | Yes | Base64-encoded RSA-SHA1 signature of the encrypted data |

### Decrypted Request Payload

The encrypted `Data` field contains the actual request parameters in JSON format.

### Response Structure

All API responses follow this standardized format:

```json
{
  "IsSuccess": true,
  "SuccessCode": 200,
  "ErrorMessage": null,
  "ErrorList": [],
  "data": {
    // Response data object
  }
}
```

**Response Fields:**

| Field | Type | Description |
|-------|------|-------------|
| `IsSuccess` | boolean | Indicates if the request was successful |
| `SuccessCode` | integer | HTTP status code (200 for success) |
| `ErrorMessage` | string | Error message if request failed (null on success) |
| `ErrorList` | array | List of detailed error objects |
| `data` | object | Response payload containing requested data |

---

## API Endpoints

### 1. Create Name Reconciliation Order

Creates a new KYC name reconciliation request to verify a bank account holder's name.

**Endpoint:** `POST /KYC/NameRecon`

**Request Parameters (Decrypted):**

```json
{
  "MerchantReferenceId": "string",
  "MerchantCode": "string",
  "CurrencyCode": "string",
  "BankCode": "string",
  "BankAccountNumber": "string",
  "BankAccountName": "string",
  "NotifyUrl": "string",
  "CreatedBy": "string"
}
```

**Parameter Descriptions:**

| Parameter | Type | Required | Max Length | Description |
|-----------|------|----------|------------|-------------|
| `MerchantReferenceId` | string | Yes | 50 | Your unique reference ID for this transaction |
| `MerchantCode` | string | Yes | 10 | Your assigned merchant code |
| `CurrencyCode` | string | Yes | 5 | ISO 4217 currency code (e.g., THB, VND) |
| `BankCode` | string | Yes | 20 | Bank identifier code |
| `BankAccountNumber` | string | Yes | 50 | Customer's bank account number |
| `BankAccountName` | string | Yes | 100 | Customer's name to verify against bank records |
| `NotifyUrl` | string | Yes | 250 | Callback URL for receiving status updates |
| `CreatedBy` | string | Yes | 50 | User or system identifier creating the request |

**Success Response (200 OK):**

```json
{
  "IsSuccess": true,
  "SuccessCode": 200,
  "ErrorMessage": null,
  "ErrorList": [],
  "data": {
    "OrderId": "KYC2025111300000221",
    "MerchantReferenceId": "MERCH-REF-12345",
    "Status": "Pending",
    "CreatedAt": "2025-11-13T10:30:00Z"
  }
}
```

**Response Fields:**

| Field | Type | Description |
|-------|------|-------------|
| `OrderId` | string | System-generated unique order identifier |
| `MerchantReferenceId` | string | Your reference ID (echoed back) |
| `Status` | string | Current order status (Pending, Processing, Success, Failed, Timeout) |
| `CreatedAt` | datetime | Timestamp when order was created (UTC) |

**Error Response (400 Bad Request):**

```json
{
  "IsSuccess": false,
  "SuccessCode": 0,
  "ErrorMessage": "OMP10000",
  "ErrorList": [
    {
      "ErrorCode": "OMP10000",
      "ErrorDescription": "Duplicate Merchant Reference Number."
    }
  ],
  "data": null
}
```

**Status Codes:**

- `200 OK` - Request successful, order created
- `400 Bad Request` - Invalid request parameters
- `500 Internal Server Error` - Server error occurred

---

### 2. Requery Name Reconciliation Status

Retrieves the current status and results of a previously submitted name reconciliation request.

**Endpoint:** `GET /KYC/NameRecon`

**Request Parameters (Decrypted):**

```json
{
  "MerchantReferenceId": "string",
  "MerchantCode": "string"
}
```

**Parameter Descriptions:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `MerchantReferenceId` | string | Yes | Your unique reference ID from the create request |
| `MerchantCode` | string | Yes | Your assigned merchant code |

**Success Response (200 OK):**

```json
{
  "IsSuccess": true,
  "SuccessCode": 200,
  "ErrorMessage": null,
  "ErrorList": [],
  "data": {
    "OrderId": "KYC2025111300000221",
    "MerchantReferenceId": "MERCH-REF-12345",
    "AccountHolderName": "John Michael Smith",
    "SimilarityScore": 0.95,
    "Status": "Success",
    "CreatedAt": "2025-11-13T10:30:00Z",
    "UpdatedAt": "2025-11-13T10:30:45Z",
    "ErrorCode": null,
    "ErrorDescription": null
  }
}
```

**Response Fields:**

| Field | Type | Description |
|-------|------|-------------|
| `OrderId` | string | System-generated unique order identifier |
| `MerchantReferenceId` | string | Your reference ID |
| `AccountHolderName` | string | Actual account holder name from bank records |
| `SimilarityScore` | decimal | Name matching score (0.00 to 1.00, null if not completed) |
| `Status` | string | Current status (Pending, Processing, Success, Failed, Timeout) |
| `CreatedAt` | datetime | Order creation timestamp (UTC) |
| `UpdatedAt` | datetime | Last update timestamp (UTC) |
| `ErrorCode` | string | Error code if verification failed |
| `ErrorDescription` | string | Detailed error description if applicable |

**Error Response (400 Bad Request):**

```json
{
  "IsSuccess": false,
  "SuccessCode": 0,
  "ErrorMessage": "OMP10020",
  "ErrorList": [
    {
      "ErrorCode": "OMP10020",
      "ErrorDescription": "No KYC Name Recon Order Able To Be Found."
    }
  ],
  "data": null
}
```

**Status Codes:**

- `200 OK` - Request successful, order details returned
- `400 Bad Request` - Invalid parameters or order not found
- `500 Internal Server Error` - Server error occurred

---

## Status Codes

### Order Status Values

| Status | Description | Next Action |
|--------|-------------|-------------|
| `Pending` | Order created, awaiting processing | Wait for callback or requery later |
| `Processing` | Verification in progress | Wait for callback or requery after a few seconds |
| `Success` | Verification completed successfully | Check SimilarityScore for decision |
| `Failed` | Verification failed | Check ErrorCode and ErrorDescription |

### HTTP Status Codes

| Code | Description |
|------|-------------|
| `200` | Success |
| `400` | Bad Request - Invalid parameters |
| `401` | Unauthorized - Authentication failed |
| `500` | Internal Server Error |

---

## Error Handling

### Common Error Codes

| Error Code | Description | Resolution |
|------------|-------------|------------|
| `OMP10000` | MerchantReferenceId already exists | Use a unique reference ID |
| `OMP10020` | No KYC Name Recon Order Able To Be Found. | Check if the requested MerchantReferenceId has been successfully created at our side or if the wrong MerchantReferenceId was requested |
| `OMP99999` | General System Error. | Verify your request with support |

### Error Response Format

```json
{
  "IsSuccess": false,
  "SuccessCode": 0,
  "ErrorMessage": "OMP99999",
  "ErrorList": [
    {
      "ErrorCode": "OMP99999",
      "ErrorDescription": "General System Error."
    }
  ],
  "data": null
}
```

### Best Practices

1. **Implement Retry Logic:** For 500 errors, implement exponential backoff retry
2. **Store OrderId:** Keep the OrderId for future reference and support inquiries
3. **Monitor Callbacks:** Set up proper webhook handling for real-time status updates
4. **Handle Timeouts:** Set appropriate timeout values (recommended: 30-60 seconds)
5. **Validate Before Sending:** Validate all required fields before encryption
6. **Log All Requests:** Maintain logs for troubleshooting and audit purposes

---

## Webhooks/Callbacks

When a name reconciliation order is processed, the system will send a callback to your specified `NotifyUrl`.

### Callback Request

**Method:** `POST`  
**URL:** Your provided `NotifyUrl`  
**Content-Type:** `application/json`

**Callback Payload:**

```json
{
  "OrderId": "KYC2025102400000012",
  "MerchantReferenceId": "MERCH-REF-12345",
  "MerchantCode": "MERCHANT001",
  "AccountHolderName": "John Michael Smith",
  "SimilarityScore": 0.95,
  "Status": "Success",
  "ErrorCode": null,
  "ErrorDescription": null,
  "UpdatedAt": "2025-11-13T10:30:45Z"
}
```

### Callback Response Expected

Your endpoint should respond with text/plain **"success"** keyword along with HTTP 200 status code to acknowledge receipt:

```
success
```

### Callback Retry Policy

- Failed callbacks will be retried up to 9 times
- Retry intervals: 1 minute
- After 9 failed attempts, manual requery is required

### Callback Security

1. **Verify Source IP:** Whitelist our callback server IPs (contact support)
2. **HTTPS Only:** Ensure your NotifyUrl uses HTTPS
3. **Idempotency:** Handle duplicate callbacks gracefully

---

## Code Examples

### Complete C# Implementation with Encryption

```csharp
using System;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Newtonsoft.Json;

public class KYCNameReconClient
{
    private readonly HttpClient _httpClient;
    private readonly string _baseUrl;
    private readonly string _merchantCode;
    private readonly string _aesKey;
    private readonly string _privateKeyXml;

    public KYCNameReconClient(string baseUrl, string merchantCode, string aesKey, string privateKeyXml)
    {
        _httpClient = new HttpClient();
        _baseUrl = baseUrl;
        _merchantCode = merchantCode;
        _aesKey = aesKey;
        _privateKeyXml = privateKeyXml;
    }

    // AES Encryption
    private string EncryptAES(string plainText, string key)
    {
        using (Aes aes = Aes.Create())
        {
            aes.Key = Encoding.UTF8.GetBytes(key);
            aes.IV = Encoding.UTF8.GetBytes(key); // Use same key as IV
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using (ICryptoTransform encryptor = aes.CreateEncryptor(aes.Key, aes.IV))
            using (MemoryStream msEncrypt = new MemoryStream())
            using (CryptoStream csEncrypt = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write))
            using (StreamWriter swEncrypt = new StreamWriter(csEncrypt))
            {
                swEncrypt.Write(plainText);
                swEncrypt.Close();
                return Convert.ToBase64String(msEncrypt.ToArray());
            }
        }
    }

    // RSA Signing
    private string SignWithRSA_SHA1(string data, string privateKeyXml)
    {
        using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
        {
            rsa.FromXmlString(privateKeyXml);
            byte[] dataBytes = Encoding.UTF8.GetBytes(data);
            byte[] signatureBytes = rsa.SignData(dataBytes, CryptoConfig.MapNameToOID("SHA1"));
            return Convert.ToBase64String(signatureBytes);
        }
    }

    // Create encrypted request
    private APIRequestModel CreateEncryptedRequest(object payload)
    {
        // Step 1: Convert to JSON
        string jsonPayload = JsonConvert.SerializeObject(payload);

        // Step 2: Encrypt with AES
        string encryptedData = EncryptAES(jsonPayload, _aesKey);

        // Step 3: Sign with RSA
        string signature = SignWithRSA_SHA1(encryptedData, _privateKeyXml);

        // Step 4: Create request model
        return new APIRequestModel
        {
            MerchantCode = _merchantCode,
            Data = encryptedData,
            Signature = signature
        };
    }

    public async Task<KYCNameReconCreateResponseDTO> CreateOrderAsync(
        string merchantReferenceId,
        string bankCode,
        string accountNumber,
        string accountName,
        string notifyUrl,
        string currencyCode = "THB")
    {
        var payload = new
        {
            MerchantReferenceId = merchantReferenceId,
            MerchantCode = _merchantCode,
            CurrencyCode = currencyCode,
            BankCode = bankCode,
            BankAccountNumber = accountNumber,
            BankAccountName = accountName,
            NotifyUrl = notifyUrl,
            CreatedBy = "API_Client"
        };

        var encryptedRequest = CreateEncryptedRequest(payload);

        var content = new StringContent(
            JsonConvert.SerializeObject(encryptedRequest),
            Encoding.UTF8,
            "application/json");

        var response = await _httpClient.PostAsync(
            $"{_baseUrl}/KYC/NameRecon",
            content);

        var responseContent = await response.Content.ReadAsStringAsync();
        var result = JsonConvert.DeserializeObject<APIResponse<KYCNameReconCreateResponseDTO>>(responseContent);

        if (result.IsSuccess)
        {
            return result.data;
        }
        else
        {
            throw new Exception($"API Error: {result.ErrorMessage}");
        }
    }

    public async Task<KYCNameReconRequeryResponseDTO> RequeryOrderAsync(string merchantReferenceId)
    {
        var payload = new
        {
            MerchantReferenceId = merchantReferenceId,
            MerchantCode = _merchantCode
        };

        var encryptedRequest = CreateEncryptedRequest(payload);
        
        var response = await _httpClient.GetAsync(
            $"{_baseUrl}/KYC/NameRecon?MerchantCode={_merchantCode}&Data={Uri.EscapeDataString(encryptedRequest.Data)}&Signature={Uri.EscapeDataString(encryptedRequest.Signature)}");

        var responseContent = await response.Content.ReadAsStringAsync();
        var result = JsonConvert.DeserializeObject<APIResponse<KYCNameReconRequeryResponseDTO>>(responseContent);

        if (result.IsSuccess)
        {
            return result.data;
        }
        else
        {
            throw new Exception($"API Error: {result.ErrorMessage}");
        }
    }
}

// Models
public class APIRequestModel
{
    public string MerchantCode { get; set; }
    public string Data { get; set; }
    public string Signature { get; set; }
}

public class APIResponse<T>
{
    public bool IsSuccess { get; set; }
    public int SuccessCode { get; set; }
    public string ErrorMessage { get; set; }
    public List<ErrorDTO> ErrorList { get; set; }
    public T data { get; set; }
}

// Usage Example
var client = new KYCNameReconClient(
    "https://mapi.optimuspay88.com/APIM",
    "MERCHANT001",
    "your-32-byte-aes-key-here-12345", // 32 characters
    "<RSAKeyValue><Modulus>...</Modulus><Exponent>...</Exponent><D>...</D></RSAKeyValue>"
);

try
{
    var result = await client.CreateOrderAsync(
        merchantReferenceId: "ORDER-2025-001",
        bankCode: "KBANK",
        accountNumber: "1234567890",
        accountName: "John Smith",
        notifyUrl: "https://yoursite.com/webhook/kyc"
    );

    Console.WriteLine($"Order Created: {result.OrderId}");
    Console.WriteLine($"Status: {result.Status}");

    // Wait a few seconds then requery
    await Task.Delay(5000);

    var status = await client.RequeryOrderAsync("ORDER-2025-001");
    Console.WriteLine($"Similarity Score: {status.SimilarityScore}");
}
catch (Exception ex)
{
    Console.WriteLine($"Error: {ex.Message}");
}
```

### Complete Node.js Implementation with Encryption

```javascript
const axios = require('axios');
const crypto = require('crypto');

class KYCNameReconClient {
    constructor(baseUrl, merchantCode, aesKey, privateKeyPath) {
        this.baseUrl = baseUrl;
        this.merchantCode = merchantCode;
        this.aesKey = aesKey;
        this.privateKey = require('fs').readFileSync(privateKeyPath, 'utf8');
    }

    // AES Encryption
    encryptAES(plainText) {
        const cipher = crypto.createCipheriv(
            'aes-256-cbc',
            Buffer.from(this.aesKey, 'utf8'),
            Buffer.from(this.aesKey, 'utf8') // Use same key as IV
        );
        
        let encrypted = cipher.update(plainText, 'utf8', 'base64');
        encrypted += cipher.final('base64');
        return encrypted;
    }

    // RSA Signing
    signWithRSA_SHA1(data) {
        const sign = crypto.createSign('RSA-SHA1');
        sign.update(data);
        sign.end();
        return sign.sign(this.privateKey, 'base64');
    }

    // Create encrypted request
    createEncryptedRequest(payload) {
        // Step 1: Convert to JSON
        const jsonPayload = JSON.stringify(payload);

        // Step 2: Encrypt with AES
        const encryptedData = this.encryptAES(jsonPayload);

        // Step 3: Sign with RSA
        const signature = this.signWithRSA_SHA1(encryptedData);

        // Step 4: Create request model
        return {
            MerchantCode: this.merchantCode,
            Data: encryptedData,
            Signature: signature
        };
    }

    async createOrder(params) {
        const payload = {
            MerchantReferenceId: params.merchantReferenceId,
            MerchantCode: this.merchantCode,
            CurrencyCode: params.currencyCode || 'THB',
            BankCode: params.bankCode,
            BankAccountNumber: params.accountNumber,
            BankAccountName: params.accountName,
            NotifyUrl: params.notifyUrl,
            CreatedBy: params.createdBy || 'API_Client'
        };

        const encryptedRequest = this.createEncryptedRequest(payload);

        try {
            const response = await axios.post(
                `${this.baseUrl}/KYC/NameRecon`,
                encryptedRequest,
                { headers: { 'Content-Type': 'application/json' } }
            );

            if (response.data.IsSuccess) {
                return response.data.data;
            } else {
                throw new Error(response.data.ErrorMessage);
            }
        } catch (error) {
            throw new Error(`API Error: ${error.message}`);
        }
    }

    async requeryOrder(merchantReferenceId) {
        const payload = {
            MerchantReferenceId: merchantReferenceId,
            MerchantCode: this.merchantCode
        };

        const encryptedRequest = this.createEncryptedRequest(payload);

        try {
            const response = await axios.get(
                `${this.baseUrl}/KYC/NameRecon`,
                {
                    params: {
                        MerchantCode: this.merchantCode,
                        Data: encryptedRequest.Data,
                        Signature: encryptedRequest.Signature
                    },
                    headers: { 'Content-Type': 'application/json' }
                }
            );

            if (response.data.IsSuccess) {
                return response.data.data;
            } else {
                throw new Error(response.data.ErrorMessage);
            }
        } catch (error) {
            throw new Error(`API Error: ${error.message}`);
        }
    }
}

// Usage
const client = new KYCNameReconClient(
    'https://mapi.optimuspay88.com/APIM',
    'MERCHANT001',
    'your-32-byte-aes-key-here-12345', // 32 characters
    './private_key.pem'
);

(async () => {
    try {
        const result = await client.createOrder({
            merchantReferenceId: 'ORDER-2025-001',
            bankCode: 'KBANK',
            accountNumber: '1234567890',
            accountName: 'John Smith',
            notifyUrl: 'https://yoursite.com/webhook/kyc'
        });

        console.log('Order Created:', result.OrderId);
        console.log('Status:', result.Status);

        // Requery after a delay
        setTimeout(async () => {
            const status = await client.requeryOrder('ORDER-2025-001');
            console.log('Similarity Score:', status.SimilarityScore);
        }, 5000);
    } catch (error) {
        console.error('Error:', error.message);
    }
})();
```

### Complete Python Implementation with Encryption

```python
import requests
import json
import base64
import time
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.PublicKey import RSA
from Crypto.Signature import PKCS1_v1_5
from Crypto.Hash import SHA

class KYCNameReconClient:
    def __init__(self, base_url, merchant_code, aes_key, private_key_path):
        self.base_url = base_url
        self.merchant_code = merchant_code
        self.aes_key = aes_key
        
        with open(private_key_path, 'r') as f:
            self.private_key = RSA.import_key(f.read())

    # AES Encryption
    def encrypt_aes(self, plain_text):
        key = self.aes_key.encode('utf-8')
        cipher = AES.new(key, AES.MODE_CBC, key)  # Use same key as IV
        padded_data = pad(plain_text.encode('utf-8'), AES.block_size)
        encrypted = cipher.encrypt(padded_data)
        return base64.b64encode(encrypted).decode('utf-8')

    # RSA Signing
    def sign_with_rsa_sha1(self, data):
        signer = PKCS1_v1_5.new(self.private_key)
        hash_obj = SHA.new(data.encode('utf-8'))
        signature = signer.sign(hash_obj)
        return base64.b64encode(signature).decode('utf-8')

    # Create encrypted request
    def create_encrypted_request(self, payload):
        # Step 1: Convert to JSON
        json_payload = json.dumps(payload)

        # Step 2: Encrypt with AES
        encrypted_data = self.encrypt_aes(json_payload)

        # Step 3: Sign with RSA
        signature = self.sign_with_rsa_sha1(encrypted_data)

        # Step 4: Create request model
        return {
            'MerchantCode': self.merchant_code,
            'Data': encrypted_data,
            'Signature': signature
        }

    def create_order(self, merchant_reference_id, bank_code, account_number, 
                     account_name, notify_url, currency_code='THB'):
        payload = {
            'MerchantReferenceId': merchant_reference_id,
            'MerchantCode': self.merchant_code,
            'CurrencyCode': currency_code,
            'BankCode': bank_code,
            'BankAccountNumber': account_number,
            'BankAccountName': account_name,
            'NotifyUrl': notify_url,
            'CreatedBy': 'API_Client'
        }

        encrypted_request = self.create_encrypted_request(payload)

        response = requests.post(
            f'{self.base_url}/KYC/NameRecon',
            json=encrypted_request,
            headers={'Content-Type': 'application/json'}
        )

        result = response.json()
        
        if result['IsSuccess']:
            return result['data']
        else:
            raise Exception(f"API Error: {result['ErrorMessage']}")

    def requery_order(self, merchant_reference_id):
        payload = {
            'MerchantReferenceId': merchant_reference_id,
            'MerchantCode': self.merchant_code
        }

        encrypted_request = self.create_encrypted_request(payload)

        response = requests.get(
            f'{self.base_url}/KYC/NameRecon',
            params={
                'MerchantCode': self.merchant_code,
                'Data': encrypted_request['Data'],
                'Signature': encrypted_request['Signature']
            },
            headers={'Content-Type': 'application/json'}
        )

        result = response.json()
        
        if result['IsSuccess']:
            return result['data']
        else:
            raise Exception(f"API Error: {result['ErrorMessage']}")

# Usage
client = KYCNameReconClient(
    'https://mapi.optimuspay88.com/APIM',
    'MERCHANT001',
    'your-32-byte-aes-key-here-12345',  # 32 characters
    'private_key.pem'
)

try:
    result = client.create_order(
        merchant_reference_id='ORDER-2025-001',
        bank_code='KBANK',
        account_number='1234567890',
        account_name='John Smith',
        notify_url='https://yoursite.com/webhook/kyc'
    )

    print(f"Order Created: {result['OrderId']}")
    print(f"Status: {result['Status']}")

    # Wait and requery
    time.sleep(5)

    status = client.requery_order('ORDER-2025-001')
    print(f"Similarity Score: {status['SimilarityScore']}")

except Exception as e:
    print(f"Error: {str(e)}")
```

## Technical Support

Kindly contact OptimusPay developers for any further detailed inquiries during integration.

---

## Appendix

### Supported Banks (Thailand - THB)

| Bank Code | Bank Name | English Bank Name |
|-----------|-----------|-------------------|
| KBANK | ธนาคาร กสิกรไทย จำกัด (มหาชน) | KASIKORNBANK PCL |
| BBPCL | ธนาคาร กรุงเทพ จำกัด (มหาชน) | Bangkok Bank Public Company LTD. |
| KTBPC | ธนาคาร กรุงไทย จำกัด (มหาชน) | Krung Thai Bank Public Company LTD. |
| TBPC | ธนาคาร ทหารไทย จำกัด (มหาชน) | TMBThanachart Bank |
| TSCBPC | ธนาคาร ไทยพาณิชย์ จำกัด (มหาชน) | The Siam Commercial Bank Public Company |
| CBNA | ธนาคาร ซิตี้แบ้งค์ | Citi Bank N.A. |
| TSMBC | ธนาคาร ซูมิโตโม มิตซุย แบงกิ้ง คอร์ปอเรชั่น | The Sumitomo Mitsui Banking Corporation |
| SCBTP | ธนาคาร สแตนดาร์ดชาร์เตอร์ด (ไทย) จำกัด (มหาชน) | Standard Chartered Bank Thai PCL. |
| CIMBT | ธนาคาร ซีไอเอ็มบี ไทย จำกัด (มหาชน) | CIMB Thai Bank Public Company LTD. |
| UOBTPC | ธนาคาร ยูโอบี จำกัด (มหาชน) | United Overseas Bank (Thai) Public Company LTD. |
| BAY | ธนาคาร กรุงศรีอยุธยา จำกัด (มหาชน) | Bank of Ayudhya Public Company LTD. |
| TGSB | ธนาคาร ออมสิน | The Government Saving Bank |
| HASCLTD | ธนาคาร ฮ่องกงและเซี่ยงไฮ้ จำกัด | The Hongkong and Shanghai Corporation LTD. |
| DBA | ธนาคาร ดอยซ์แบงก็ | Deutsche Bank Aktiengesellschaft |
| GHB | ธนาคาร อาคารสงเคราะห์ | Government Housing Bank |
| BFAAAC | ธนาคารเพื่อการเกษตรและสหกรณ์การเกษตร | Bank for Agriculture and Agricultural Co-Operatives |
| MCBLTD | ธนาคาร มิซูโฮ คอร์ปอเรต จำกัด สาขากรุงเทพฯ | Mizuho Corporate Bank |
| BPT | ธนาคารบีเอ็นพี พารีบาส์ สาขากรุงเทพฯ | BNP Paribas Thailand |
| BOCPCL | ธนาคารแห่งประเทศจีน (ไทย) | Bank of China (Thai) PCL |
| IBOT | ธนาคารอิสลามแห่งประเทศไทย | Islamic Bank of Thailand |
| TB | ธนาคาร ทิสโก้ จำกัด (มหาชน) | TISCO Bank PCL |
| KBP | ธนาคาร เกียรตินาคิน จำกัด (มหาชน) | Kiatnakin Bank PCL |
| ICBCPCL | ธนาคาร ไอซีบีซี (ไทย) จำกัด (มหาชน) | Industrial and Commercial Bank of China (Thai) PCL |
| TTCRB | ธนาคาร ไทยเครดิต เพื่อรายย่อย | The Thai Credit Retail Bank |
| LHB | ธนาคาร แลนด์ แอนด์ เฮ้าส์ | Land and Houses Bank |
| JCBBB | ธนาคาร เจพีมอร์แกน เชส สาขากรุงเทพฯ | JPMorgan Chase Bank, Bangkok Branch |
| MICB | ธนาคาร เมกะ สากลพาณิชย์ จำกัด (มหาชน) | Mega International Commercial Bank |
| BOANAS | ธนาคาร แห่งอเมริกาฯ | Bank of America NT and SA |
| IOB | IOB*IOB*อินเดียนโอเวอร์ซีส์ | IOB*IOB*Indian Oversea Bank |
| ANZ | ธนาคารแลนด์ แอนด์ เฮ้าส์ จำกัด (มหาชน) | ANZ Bank (Thai) |

### Supported Banks (Vietnam - VND)

| Bank Code | English Bank Name |
|-----------|---------------------|
| MBB | Military Commercial Joint Stock Bank (MB) |
| VCB | Bank for Foreign Trade of Vietnam (Vietcombank) |
| VCBCORP | Bank for Foreign Trade of Vietnam (Vietcombank) - Corporate |
| BIDV | Bank for Investment and Development of Vietnam |
| BIDVCORP | Bank for Investment and Development of Vietnam - Corporate |
| VBNTT | Vietnam Thuong Tin Commercial Joint Stock Bank (Vietbank) |
| TEC | Vietnam Technological and Commercial Joint Stock Bank (Techcombank) |
| TECCORP | Vietnam Technological and Commercial Joint Stock Bank (Techcombank) - Corporate |
| SAB | Saigon Thuong Tin Commercial Joint Stock Bank (Sacombank) |
| SABCORP | Saigon Thuong Tin Commercial Joint Stock Bank (Sacombank) - Corporate |
| VPB | Vietnam Prosperity Joint Stock Commercial Bank (VPBank) |
| EXB | Vietnam Export Import Commercial Joint Stock Bank (Eximbank) |
| ABB | An Binh Commercial Joint Stock Bank (ABBANK) |
| ACB | Asia Commercial Joint Stock Bank |
| ACBCORP | Asia Commercial Joint Stock Bank - Corporate |
| AGR | Vietnam Bank for Agriculture and Rural Development (Agribank) |
| BAB | Bac A Commercial Joint Stock Bank (NASB) |
| BVB | Bao Viet Joint Stock Commercial Bank |
| CBB | Vietnam Construction Joint Stock Commercial Bank |
| VNCB | Construction Bank (CBBank) |
| CIMB | CIMB Bank Vietnam Limited |
| COOP | Vietnam Cooperative Bank (Co-opbank) |
| DBS | DBS Bank Ltd - Ho Chi Minh City Branch |
| DAB | Dong A Commercial Joint Stock Bank |
| GPB | Global Petro Commercial Joint Stock Bank |
| GPCJSB | Global Petro Sole Member Limited Commercial Bank |
| HDB | Ho Chi Minh City Development Joint Stock Commercial Bank (HDBank) |
| HLB | Hong Leong Bank Vietnam Limited |
| HSBC | HSBC Bank Vietnam Limited |
| HSCB | HSBC Vietnam |
| IBKHCM | Industrial Bank of Korea - Ho Chi Minh City Branch |
| VTN | Vietnam Joint Stock Commercial Bank for Industry and Trade (VietinBank) |
| IDB | Indovina Bank Limited (IVB) |
| IVB | Indovina Bank |
| KMBHCM | Kookmin Bank - Ho Chi Minh City Branch |
| KMBHN | Kookmin Bank - Hanoi Branch |
| KLB | Kien Long Commercial Joint Stock Bank |
| KBANK | Kasikornbank Public Company Limited - Ho Chi Minh City Branch |
| LVPB | Loc Phat Viet Nam Joint Stock Commercial Bank (LPBank) |
| PJSCB | Lien Viet Post Bank |
| MSB | Vietnam Maritime Commercial Joint Stock Bank |
| MB | Maritime Bank (MSB) |
| NAB | Nam A Commercial Joint Stock Bank (NAMABANK) |
| NCB | National Citizen Commercial Joint Stock Bank |
| NYB | Nonghyup Bank - Hanoi Branch |
| OB | Ocean Commercial Bank (OceanBank) |
| OCB | Orient Commercial Joint Stock Bank |
| OCJSB | Orient Commercial Joint Stock Bank |
| PBB | Vietnam Public Joint Stock Commercial Bank (VID Public Bank) |
| PGB | Petrolimex Group Bank (PGBank) |
| PVB | Vietnam Public Joint Stock Commercial Bank (PVcomBank) |
| PVCB | Vietnam Public Bank (PVcomBank) |
| SCB | Sai Gon Joint Stock Commercial Bank |
| SAIB | Saigon Bank (SAIGONBANK) |
| SEAB | Southeast Asia Commercial Joint Stock Bank |
| SACJSB | SouthEast Asia Bank (SEABANK) |
| SGB | Saigon Cong Thuong Joint Stock Commercial Bank |
| SHB | Saigon Hanoi Commercial Joint Stock Bank |
| SHBVN | Shinhan Bank Vietnam Limited |
| CAKE | Vietnam Prosperity Commercial Joint Stock Bank - Cake by VPBank |
| UB | Vietnam Prosperity Commercial Joint Stock Bank - Ubank by VPBank |
| SC | Standard Chartered Bank Vietnam Limited |
| TPB | Tien Phong Commercial Joint Stock Bank |
| UOB | United Overseas Bank Vietnam Limited |
| VAB | Viet A Commercial Joint Stock Bank |
| VACJSB | Vietnam Asia Bank (VietABank) |
| VICB | Ban Viet Commercial Joint Stock Bank (BVBank) / Viet Capital Bank |
| VIB | Vietnam International Commercial Joint Stock Bank |
| VRB | Viet Nga Joint Venture Bank (VRB) / Vietnam - Russia Joint Venture Bank |
| VTTCJSB | Vietnam Thuong Tin Bank (VietBank) |
| WRB | Woori Bank Vietnam Limited |

### Supported Currencies

- THB - Thai Baht
- VND - Vietnamese Dong

### Changelog

**Version 1.0 (November 2025)**
- Initial API release
- Support for Create and Requery endpoints
- Webhook callback implementation
- Multi-bank support for Thailand and Vietnam

---

**Document Version:** 1.0  
**Last Updated:** November 17, 2025  
**© 2025 OptimusPay. All rights reserved.**
