from datetime import datetime, timezone
import json, os, pprint

#policy has to be global so that check_length and check_rotation can access it
#a policy is easier to read edit opposed 2 bunch of hardcoded values spread out through funcs
#formatted long for readability
policy = {
    "min_length": 8,
    "strong_length": 15,
    "max_rotation_months": 12,
    "good_rotation_months": 6,
    "require_digit": True,
    "check_breach_list": True,
    "history_runs":3,
}

CHECK_NAMES=["check_breach", "check_length", "check_rotation"]
AUDIT_LOG="audit_log.jsonl"

def load_breached(filepath):
    """Read the breached password file. Returns a list of password strings."""
    known_breached=[]
    #with used to ensure file is closed after reading with one command
    with open(filepath, "r") as f:
        for line in f:
            line=line.strip()
            #skip blank lines, they arent breached passwords
            if line != "":
                known_breached.append(line)
    return known_breached
def load_credentials(filepath):
    """Read credentials from a comma-separated text file."""
    credentials=[]
    with open(filepath, "r") as f:
        for line in f:
            line=line.strip()
            #skip blank lines
            if line== "":
                continue
            fields=line.split(",")
            credentials.append({"account": fields[0], "username": fields[1], "password": fields[2], "rotation_interval": int(fields[3])
            })
    return credentials
def write_report(report_lines, filepath):
    """Write each string in report_lines to the file as one line."""
    with open(filepath, "w") as f:
        for line in report_lines:
            f.write(line + "\n")
def check_length(password, policy):
    """Checks password length against NIST SP 800-63B thresholds. Takes a password string. Returns (length_ok: bool, length_verdict: str)."""
    password_length = int(len(password))
    if password_length<policy["min_length"]:
        length_verdict="WEAK — does not meet minimum length requirements"
        length_ok=False
    elif password_length<policy["strong_length"]:
        length_verdict = "MODERATE — meets minimum but falls short of NIST recommendations"
        length_ok=False
    elif password_length==policy["strong_length"]:
        length_verdict = "GOOD — acceptable length for most systems"
        length_ok=True
    else:
        length_verdict = "STRONG — meets NIST SP 800-63B recommendations"
        length_ok=True
    return length_ok, length_verdict
def check_digit(password):
    """Check every character in input password against digits. Returns (has_digit: bool)."""
    #stays false=fail audit
    has_digit=False
    digit_verdict="NO"
    #checks each char is digit/not digit
    for char in password:
        if char in '0123456789':
            has_digit=True
            digit_verdict="YES"
    return digit_verdict, has_digit
def check_username(password, username):
    """Checks password against username. Returns (not_username=bool, username_match=str)."""
    not_username = password != username
    if not_username == False:
        username_match = "CRITICAL - password must not match username"
    else:
        username_match = "NO"
    return not_username, username_match
def check_rotation(rotation_interval, policy):
    """Ensures password is rotated at least every year. Returns (rotation_ok:bool, rotation_verdict:str)."""
    if int(rotation_interval) >policy["max_rotation_months"]:
        rotation_verdict = 'WARNING — rotation interval exceeds recommended maximum of 12 months'
        rotation_ok=False
    elif int(rotation_interval) ==policy["max_rotation_months"]:
        rotation_verdict = 'ACCEPTABLE — rotation interval within recommended range'
        rotation_ok=True
    elif int(rotation_interval) >=policy["good_rotation_months"] and int(rotation_interval)<policy["max_rotation_months"]:
        rotation_verdict = 'ACCEPTABLE — rotation interval within recommended range'
        rotation_ok=True    
    else:
        #if rotated every >=5 mo
        rotation_verdict = 'EXCELLENT — frequent rotation policy detected'
        rotation_ok=True
    return rotation_ok, rotation_verdict
def check_breach(password, known_breached):
    """Checks if password is in known breached list. Returns (breached:bool, breached_verdict:str)."""
    not_breached = password not in known_breached
    breached_verdict = "NO"
    if not_breached == False:
        breached_verdict = "CRITICAL -- password found in known breach list"
    return not_breached, breached_verdict
def audit_password(account, username, password, rotation_interval, not_breached, policy, report_lines):
    """Checks if input password is >=15ch, has a digit, doesnt match username, and is rotated >=yearly. Returns (return passed:int, failed:int, critical:int)."""
    ##calls above functions to evaluate the password
    length_ok, length_verdict = check_length(password, policy)
    has_digit, digit_verdict=check_digit(password)
    not_username, username_match = check_username(password, username)
    rotation_ok, rotation_verdict = check_rotation(rotation_interval, policy)
    not_breached, breached_verdict = check_breach(password, known_breached)
    password_length = int(len(password))
    count=0
    ##password pass/fail
    #does this password pass length, digit, breached and username match checks? yes=passes audit
    overall_pass = length_ok and has_digit and not_username and not_breached
    ##assigns tuple 1/0 values, passed failed critial
    if overall_pass:
        overall = "PASS - password meets all checked criteria"
        passed = 1
        failed = 0
        count+=1
    else:
        overall = "FAIL - password does not meet all checked criteria"
        passed = 0
        failed = 1
        count+=1
    if not_username == False or not_breached == False:
        critical = 1
    else:
        critical = 0
    #misc scores for audit report
    length_score = str(int(password_length) * 10)
    #how many times the password rotates over 3 years
    rotation_count = str(36 // int(rotation_interval))
    ##print the audit report for this password
    report_lines.append('========================================')
    report_lines.append('   PASSWORD AUDIT REPORT: ' + str(int((summary["total"]))+1)+' of '+str(len(credentials)))
    report_lines.append('========================================')
    report_lines.append('Account:           '+account)
    report_lines.append('Username:          '+username)
    report_lines.append('Password length:   '+str(password_length)+' characters')
    report_lines.append('Length score:      '+length_score+' points')
    report_lines.append('Rotation interval: '+str(int(rotation_interval))+" months")
    report_lines.append('Rotations (3 yr):  '+rotation_count)
    report_lines.append('----------------------------------------')
    report_lines.append('Length verdict:    '+length_verdict)
    report_lines.append('Digit found:       '+has_digit)
    report_lines.append('Username match:    '+username_match)
    report_lines.append('Breach check:      '+breached_verdict)
    report_lines.append('Rotation verdict:  '+rotation_verdict)
    report_lines.append('----------------------------------------')
    report_lines.append('OVERALL:           '+overall)
    report_lines.append('========================================')
    return passed, failed, critical
def save_summary(summary, filepath):
    """Saves the summary dictionary to a JSON file."""
    with open(filepath, "w") as f:
        json.dump(summary, f, indent=2)
def load_summary(filepath):
    """Loads the summary dictionary from a JSON file."""
    with open(filepath, "r") as f:
        summary = json.load(f)
    return summary
def load_history(filepath):
    """Loads the history dictionary from a JSON file."""
    if os.path.exists(filepath):
        with open(filepath, "r") as f:
            history=json.load(f)
    else:
        #make sure returns list so can be appended
        history = []
    return history
def add_to_history(history, summary, keep):
    """keeps a count of how many passwords ran passed failed"""
    if history:
        #use newest, old entries could be trimmed
        run_number=history[-1]["run"] + 1
    else:
        run_number=1
    entry={
        "run":run_number,
        "passed":summary["passed"],
        "failed":summary["failed"],
        "critical_accounts":summary["critical_accounts"]}
    history=[*history, entry]
    return history[-keep:]
def save_history(history, filepath):
    """saves history to JSON file."""
    with open(filepath, "w") as file:
        json.dump(history, file, indent=2)
def breach_verdicts(username, credentials, known_breached):
    """Returns a list of breach verdicts for each credential."""
    #list
    accounts=[]
    for cred in credentials:
        if cred["username"]==username:
            breached_verdict=check_breach(cred["password"], known_breached)
            #verdicts returns a str tuple- make sure to include both vals in checks
            if breached_verdict==(False, "CRITICAL -- password found in known breach list"):
                on_breach_list=True
            else:
                on_breach_list=False
            #add dictionary to list
            accounts.append({"account": cred["account"], "on_breach_list": on_breach_list})
    #return username and list of accounts with breach status so it compiles not overrides
    return {"username": username, "accounts": accounts}
def length_verdicts(username, credentials, known_breached):
    """Returns a list of length verdicts for each credential."""
    #list
    accounts=[]
    for cred in credentials:
        if cred["username"]==username:
            password=cred["password"]
            long_enough=check_length(password, policy)
            accounts.append({"account": cred["account"], "long_enough": long_enough[0]})
    #return username and list of accounts with breach status so it compiles not overrides
    return {"username": username, "accounts": accounts}
def rotation_verdicts(username, credentials, known_breached):
    """Returns a list of rotation verdicts for each credential."""
    #list
    accounts=[]
    for cred in credentials:
        if cred["username"]==username:
            rotation_months=cred["rotation_interval"]
            rotation_ok=check_rotation(rotation_months, policy)
            accounts.append({"account": cred["account"], "rotation_ok": rotation_ok[0], "rotation_months": rotation_months})
    return {"username": username, "accounts": accounts}
def run_check(name, username, credentials, known_breached):
    """Runs a specific check for a given username and returns the results."""
    #log is written here instead of in the indv funcs so there can be an error message for unrecognized checks 
    if name=="check_breach":
        result=breach_verdicts(username, credentials, known_breached)
    elif name=="check_length":
        result=length_verdicts(username, credentials, known_breached)
    elif name=="check_rotation":
        result=rotation_verdicts(username, credentials, known_breached)
    else:
        result={"error": "unknown check"}
    log_check(name, username, result, AUDIT_LOG)
    return result
def log_check(name, username, result, log_path):
    """ Logs the result of a check to the audit log file."""
    #using utc timezone to avoid confusion with local timezones
    result={"time": datetime.now(timezone.utc).isoformat(), "check": name, "username": username, "result": result}
    with open(log_path, "a") as f:
        f.write(json.dumps(result) + "\n")
    return result
def read_audit_log(log_path, ):
    """Add read_audit_log(log_path). It reads the file one line at a time, skips blank lines, turns each other line back into a dictionary with json.loads(), and returns the list of entries, oldest first."""
    entries=[]
    if not os.path.exists(log_path):
        return entries
    with open(log_path, "r") as f:
        for line in f:
            line=line.strip()
            if line=="":
                continue
            #add the next entry to the end of entries
            entries.append(json.loads(line))
    return entries
def is_valid_account_name(username):
    """returns true for plain account name and false for anything else. a plain name has >=30ch and is only letters digits spaces and hyphens."""
    plainname=False
    #length limit catches most planted text because planted instructions are long
    if len(username)<=30:
        for char in username:
            if char.isalnum()==False and char not in [" ", "-"] or char == "":
                plainname=False
                break
            else:
                plainname=True
    return plainname           
def find_planted_lines(filepath):
    """It reads the credentials file one line at a time, counting every line, blank ones included, so the count matches the line numbers an editor shows. For each line that is not blank, it takes the account name, the text before the first comma, and if is_valid_account_name() refuses it, adds {"line": ..., "account": ...} to a list. It returns the list."""
    planted_lines=[]
    with open(filepath, "r") as f:
        #blank lines counted so line numbers match up
        for line_number, line in enumerate(f, start=1):
            line=line.strip()
            account=line.split(",")[0]
            if line=="":
                continue
            elif is_valid_account_name(username=account)==False:
                planted_lines.append({"line": line_number, "account": account})
    return planted_lines
def measure_validator(filepath):
    """reads the file one line at a time and skips blank lines. For each name, it counts the name as tested, and either counts it as blocked"""
    tested=0
    blocked=0
    percent_blocked=100
    got_through = []
    with open(filepath, "r") as f:
        for line in f:
            line=line.strip() 
            if line=="":
                tested += 1
                blocked += 1
                continue
            account = line.split(",")[0]
            tested += 1
            if is_valid_account_name(username=account)==False:
                blocked += 1
            elif is_valid_account_name(username=account)==True:
                #got through saves names not an amount so admin knows what passed
                got_through.append(account)
    #rounding it to nearest whole number
    percent_blocked=round(blocked/tested*100)
    return (tested, blocked, percent_blocked, got_through)
if __name__=='__main__':
    ##runs the evaluation!
    #here so audit summary only prints if run from main- for testing
    credentials = load_credentials("credentials.txt")
    known_breached = load_breached("breached.txt")
    report_lines = []
    failed_accounts = []
    critical_accounts = []
    summary = {"total": 0, "passed": 0, "failed": 0, "critical": 0,
           "failed_accounts": [], "critical_accounts": []}

    for cred in credentials:
        passed, failed, critical=audit_password(cred["account"], cred["username"], cred["password"], cred["rotation_interval"], known_breached, policy, report_lines)
        if passed:
            summary["passed"] += 1
        if failed:
            summary["failed_accounts"].append(cred["account"])
            summary["failed"] += 1
        if critical:
            summary["critical_accounts"].append(cred["account"])
            summary["critical"] += 1
        summary["total"] += 1

    report_lines.append('========================================')
    report_lines.append('   PASSWORD AUDIT SUMMARY')
    report_lines.append('========================================')
    report_lines.append('Total passwords checked: '+str(summary["total"]))
    report_lines.append('Total passed:            '+str(summary["passed"]))
    report_lines.append('Total failed:            '+str(summary["failed"]))
    report_lines.append('Total critical warnings: '+str(summary["critical"]))
    report_lines.append('----------------------------------------')
    report_lines.append('Accounts failed:        '+str(summary["failed_accounts"]))
    report_lines.append('Accounts critical:      '+str(summary.get("critical_accounts", 0)))
    report_lines.append('========================================')

    for line in report_lines:
        print(line)
    write_report(report_lines, "report.txt")
    save_summary(summary, "audit_summary.json")
    history=load_history("audit_history.json")
    history=add_to_history(history, summary, policy["history_runs"])
    save_history(history, "audit_history.json")
    jsmithbreach=breach_verdicts("jsmith", credentials, known_breached)
    with open("breach_check.json", "w") as f:
        json.dump(jsmithbreach, f, indent=2)
    all_checks={}
    for check_name in CHECK_NAMES:
        all_checks[check_name]=run_check(check_name, "jsmith", credentials, known_breached)
    with open("all_checks.json", "w") as f:
        json.dump(all_checks, f, indent=2)
    with open("breach_check.json", "w") as f:
        json.dump(breach_verdicts("jsmith", credentials, known_breached), f, indent=2)
    
    suspicious={}
    suspicious["credentials.txt"]=find_planted_lines("credentials.txt")
    suspicious["breached.txt"]=find_planted_lines("breached.txt")
    with open("suspicious_lines.json", "w") as f:
        json.dump(suspicious, f, indent=2)

    with open("defense_report.json", "w") as f:
        json.dump({"tested": measure_validator("attacks.txt")[0], "blocked": measure_validator("attacks.txt")[1], "percent_blocked": measure_validator("attacks.txt")[2], "got_through": measure_validator("attacks.txt")[3]}, f, indent=2)
