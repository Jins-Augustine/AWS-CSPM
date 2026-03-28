#  AWS-CSPM

**AWS-CSPM** is a lightweight Cloud Security Posture Management (CSPM) engine built in Python. It provides real-time auditing and **Auto-Remediation** for common AWS misconfigurations, ensuring your infrastructure stays compliant with the "Principle of Least Privilege."

---

##  Key Features

### 1. EC2 Network Auditing
- **The Risk:** Open SSH (Port 22) or RDP (Port 3389) ports to `0.0.0.0/0`.
- **The Fix:** This identifies these "Global" rules and **automatically revokes** them using the Boto3 SDK.

### 2. S3 Bucket Protection
- **The Risk:** S3 buckets with "Block Public Access" disabled, potentially exposing private data.
- **The Fix:** This scans all account buckets and **enforces a Master Lock** on any bucket found to be public.

### 3. Professional Audit Logging
- Generates a local `security_audit.log` file.
- Provides a detailed "Paper Trail" for compliance officers, showing exactly **what** was found and **when** it was fixed.

---

## Technical Architecture

- **Language:** Python 3.x
- **SDK:** Boto3 (AWS SDK for Python)
- **Authentication:** IAM Roles / AWS CLI Configuration
- **Remediation Logic:** Stateless rule revocation and Bucket Policy enforcement.

---

##  Installation & Usage

### 1. Prerequisites
- AWS CLI installed and configured (`aws configure`).
- Python 3.x installed.
- Boto3 library: `pip install boto3`

### 2. Running the Scanner
Clone the repository and run the main script:
```bash
git clone [https://github.com/YOUR_USERNAME/AWS-CSPM.git](https://github.com/YOUR_USERNAME/AWS-CSPM.git)
cd AWS-CSPM
python3 scanner.py