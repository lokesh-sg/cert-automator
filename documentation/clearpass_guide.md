# Aruba ClearPass API Setup Guide

This guide describes how to generate the **API Client ID** and **Client Secret** required for **CertAutomator** to interact with Aruba ClearPass Policy Manager (CPPM).

## Prerequisites
- Administrative access to ClearPass Policy Manager.
- Ensure the **OAuth2 API User Access** service is enabled (Default via wizard if missing).

## Steps

### 1. Navigate to API Clients
1.  Log in to **ClearPass Guest**. (Note: API Client configuration is often found in the Guest module, even for Policy Manager access).
2.  Go to **Administration > API Services > API Clients**.

### 2. Create a New Client
1.  Click **Create API client** (top right).
2.  Fill in the following details:
    -   **Name**: `cert-automator` (or any identifier).
    -   **Description**: "Certificate Automation Service".
    -   **Operator Profile**: `Super Administrator` (or a custom profile with `Certificates > Read, Write` access).
    -   **Grant Type**: Select **Client credentials**.
    -   **Access Token Lifetime**: Default is usually fine (e.g., 8 hours).

### 3. Save and Record Credentials
1.  Click **Create**.
2.  **IMPORTANT**: The system will display the **Client ID** and **Client Secret**.
    -   Copy these values immediately. The secret cannot be viewed again later.

## Configuration in CertAutomator
Once you have the credentials, configure your service in **CertAutomator** as follows:

-   **Type**: `clearpass`
-   **Host**: `https://<your-cppm-ip>` (`https://` is auto-prepended if omitted)
-   **Client ID**: Paste the Client ID from step 3.
-   **Client Secret**: Paste the Client Secret from step 3 (encrypted at rest; masked in API responses).
-   **Certificate Usage (`cert_usage`)**: `HTTPS` (default), `HTTPS(RSA)`, `HTTPS(ECC)`, `RADIUS`, `RadSec`, or `Database`.
-   **PFX Password (`pfx_password`)** *(Optional)*: Leave blank to auto-generate a random 16-character alphanumeric passphrase. Passed to OpenSSL via `env:PFX_PASS` (with `-legacy` fallback).
-   **Callback Host (`callback_host`)** *(Optional)*: Reachable IP/hostname of the CertAutomator server so ClearPass can download the staged `.pfx` over TCP port `5050` (auto-detects local IP if unset).
-   **Additional Nodes (`additional_nodes`)** *(Optional)*: Comma-separated list of IP addresses/hostnames for Subscriber nodes in the cluster (e.g., `10.1.1.2, 10.1.1.3`).
    -   The system discovers cluster Server UUIDs via `GET /api/cluster/server` and generates a **fresh, one-time-use, 10-minute** download URL (`/api/download/<token>/clearpass.pfx`) for each node to prevent token collisions.
    -   Certificates are pushed to the **Publisher** (Primary Host) and all **Subscribers** (Additional Nodes) in sequence.
