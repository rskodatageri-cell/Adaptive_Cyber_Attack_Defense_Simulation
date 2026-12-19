from database.engine import DatabaseEngine

database = DatabaseEngine()
connection = database.connect()
cursor = connection.cursor()

assessment_id = "ASSESS-20261026-005"

print("\n========================================")
print("   ASSESSMENT CONSISTENCY VERIFICATION")
print("========================================")

# 1. Check the assessment record
cursor.execute("""
    SELECT assessment_id, target_ip, target_url, status, started_at, completed_at
    FROM assessments
    WHERE assessment_id = ?
""", (assessment_id,))

assessment = cursor.fetchone()

print("\n--- ASSESSMENT RECORD ---")

if assessment:
    print(f"Assessment ID: {assessment[0]}")
    print(f"Target IP: {assessment[1]}")
    print(f"Target URL: {assessment[2]}")
    print(f"Status: {assessment[3]}")
    print(f"Started At: {assessment[4]}")
    print(f"Completed At: {assessment[5]}")
else:
    print("Assessment record not found.")

# 2. Check associated security findings
cursor.execute("""
    SELECT check_name, status, severity, finding
    FROM security_findings
    WHERE assessment_id = ?
    ORDER BY check_name
""", (assessment_id,))

findings = cursor.fetchall()

print("\n--- SECURITY FINDINGS ---")

for finding in findings:
    print(
        f"Check: {finding[0]} | "
        f"Status: {finding[1]} | "
        f"Severity: {finding[2]} | "
        f"Finding: {finding[3]}"
    )

print(f"\nTotal findings for this assessment: {len(findings)}")

# 3. Check associated learning records
cursor.execute("""
    SELECT check_name, previous_status, current_status, outcome
    FROM defense_learning
    WHERE newer_assessment_id = ?
    ORDER BY check_name
""", (assessment_id,))

learning_records = cursor.fetchall()

print("\n--- DEFENSE LEARNING RECORDS ---")

for record in learning_records:
    print(
        f"Check: {record[0]} | "
        f"Previous: {record[1]} | "
        f"Current: {record[2]} | "
        f"Outcome: {record[3]}"
    )

print(f"\nTotal learning records: {len(learning_records)}")

# 4. Summary
print("\n--- VERIFICATION SUMMARY ---")
print(f"Assessment exists: {'YES' if assessment else 'NO'}")
print(f"Assessment completed: {'YES' if assessment and assessment[3] == 'Completed' else 'NO'}")
print(f"Exactly six findings: {'YES' if len(findings) == 6 else 'NO'}")
print(f"Exactly six learning records: {'YES' if len(learning_records) == 6 else 'NO'}")

connection.close()

print("\nVerification completed.")

