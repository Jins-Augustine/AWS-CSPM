import boto3
import logging
from datetime import datetime

# 1. SETUP LOGGING (The "Report Writer")
logging.basicConfig(
    filename='security_audit.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

ec2 = boto3.client('ec2')
s3 = boto3.client('s3')

def log_and_print(message, level="info"):
    """Helper to both show the message on screen AND save it to the file."""
    print(message)
    if level == "error":
        logging.error(message)
    else:
        logging.info(message)

def scan_and_fix_ec2():
    log_and_print("\n--- Starting EC2 Security Audit ---")
    response = ec2.describe_security_groups()
    for sg in response['SecurityGroups']:
        group_id = sg['GroupId']
        for rule in sg.get('IpPermissions', []):
            for ip_range in rule.get('IpRanges', []):
                if ip_range.get('CidrIp') == '0.0.0.0/0':
                    msg = f"ALERT: Group {group_id} open on Port {rule.get('FromPort')}"
                    log_and_print(msg, "error")
                    
                    # FIX IT
                    ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[rule])
                    log_and_print(f"FIXED: Deleted dangerous rule for {group_id}")

def scan_and_fix_s3():
    log_and_print("\n--- Starting S3 Security Audit ---")
    buckets = s3.list_buckets()
    for bucket in buckets['Buckets']:
        name = bucket['Name']
        try:
            status = s3.get_public_access_block(Bucket=name)
            # If any lock is False, it's a finding
            if not all(status['PublicAccessBlockConfiguration'].values()):
                log_and_print(f"ALERT: Bucket {name} is PUBLIC!", "error")
                
                # FIX IT
                s3.put_public_access_block(
                    Bucket=name,
                    PublicAccessBlockConfiguration={'BlockPublicAcls': True, 'IgnorePublicAcls': True, 'BlockPublicPolicy': True, 'RestrictPublicBuckets': True}
                )
                log_and_print(f"FIXED: Locked down bucket {name}")
        except:
            log_and_print(f"ALERT: Bucket {name} has NO security config!", "error")

if __name__ == "__main__":
    log_and_print(f"SYSTEM START: Global Security Scan")
    scan_and_fix_ec2()
    scan_and_fix_s3()
    log_and_print("SYSTEM END: Scan Finished")