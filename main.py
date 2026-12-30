import re
import math
import string

def check_password_complexity(password):
    """
    Validates password against enterprise IAM complexity requirements.
    Returns a list of failed rules. If the list is empty, the password is strong.
    """
    rules = {
        "at least 12 characters": len(password) >= 12,
        "one uppercase letter": bool(re.search(r"[A-Z]", password)),
        "one lowercase letter": bool(re.search(r"[a-z]", password)),
        "one digit": bool(re.search(r"\d", password)),
        "one special character": bool(re.search(rf"[{re.escape(string.punctuation)}]", password)),
    }
    
    # Return only the rules that failed (where passed is False)
    return [rule for rule, passed in rules.items() if not passed]

def calculate_entropy(password):
    """
    Calculates the mathematical entropy of a password in bits.
    """
    pool_size = 0
    
    if any(char.islower() for char in password):
        pool_size += 26
    if any(char.isupper() for char in password):
        pool_size += 26
    if any(char.isdigit() for char in password):
        pool_size += 10
    if any(char in string.punctuation for char in password):
        pool_size += 32
    
    if pool_size > 0:
        entropy = len(password) * math.log2(pool_size)
        return round(entropy, 2)
    else:
        return 0.0

def main():
    print("=========================================")
    print("  Enterprise IAM Password Analyzer")
    print("=========================================")
    user_password = input("\nEnter password to analyze: ")
    
    # 1. Complexity Validation
    print("\n[1] IAM Complexity Validation:")
    failed_rules = check_password_complexity(user_password)
    
    if not failed_rules:
        print("STATUS: PASSED. Password meets all enterprise complexity requirements.")
    else:
        print("STATUS: FAILED. Password does not meet the following requirements:")
        for rule in failed_rules:
            print(f"  - {rule}")
            
    # 2. Entropy Analysis
    print("\n[2] Mathematical Entropy Analysis:")
    entropy_score = calculate_entropy(user_password)
    print(f"Calculated Entropy: {entropy_score} bits")
    
    # 3. IAM Policy Recommendation
    print("\n[3] Enterprise IAM Recommendation:")
    if entropy_score < 60:
        print("RISK LEVEL: HIGH. Password is vulnerable to AI-driven brute-force attacks.")
        print("ACTION: Enforce stricter length and character pool requirements.")
    elif entropy_score < 80:
        print("RISK LEVEL: MODERATE. Acceptable for standard user accounts.")
        print("ACTION: Recommend increasing length for privileged/admin accounts.")
    else:
        print("RISK LEVEL: LOW. Meets or exceeds enterprise privileged account standards.")
        print("ACTION: No immediate action required.")
        
    print("\n=========================================")

if __name__ == "__main__":
    main()