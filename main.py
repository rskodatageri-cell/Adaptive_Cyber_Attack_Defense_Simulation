from core import MODULE_NAME as CORE
from attacker import MODULE_NAME as ATTACKER
from defender import MODULE_NAME as DEFENDER
from ai_engine import MODULE_NAME as AI_ENGINE
from quantum_shield import MODULE_NAME as QUANTUM
from target import MODULE_NAME as TARGET
from database import MODULE_NAME as DATABASE

from core.engine import CoreEngine
from attacker.engine import AttackEngine
from target.manager import TargetManager
from target.discovery import TargetDiscovery
from target.http_checker import HTTPSecurityChecker
from database.engine import DatabaseEngine
from defender.engine import DefenderEngine
from defender.prioritizer import DefensePrioritizer
from defender.learning import DefenseLearning
from ai_engine.decision import AIDecisionEngine
from quantum_shield.assessment import QuantumAssessment


TARGET_IP = "192.168.56.101"
TARGET_URL = "http://192.168.56.101:5000"


def print_section(title):
    print("\n" + "=" * 55)
    print(f" {title}")
    print("=" * 55)


def main():
    print_section("ADAPTIVE CYBER SECURITY TOOL")
    print("\nSystem starting...\n")

    modules = [
        CORE,
        ATTACKER,
        DEFENDER,
        AI_ENGINE,
        QUANTUM,
        TARGET,
        DATABASE
    ]

    for module in modules:
        print(f"[READY] {module}")

    database = DatabaseEngine()
    database.initialize()

    # 1. Core Engine
    print_section("CORE ENGINE")

    core = CoreEngine()
    core.start()

    # 2. Configure target
    print_section("TARGET CONFIGURATION")

    target_manager = TargetManager()
    target_manager.set_target(TARGET_IP)
    target_manager.show_status()

    database.add_target(
        target_manager.get_target(),
        "Laboratory",
        "Ready"
    )

    # 3. Discover target services
    print_section("TARGET DISCOVERY")

    discovery_success = False
    verified_services = []

    try:
        discovery = TargetDiscovery()
        verified_services = discovery.scan_target(TARGET_IP)
        discovery_success = discovery.status == "Completed"

        if discovery_success:
            print("[SUCCESS] Target discovery completed.")
            print(f"[SUCCESS] Verified services: {verified_services}")
        else:
            print("[WARNING] Target discovery did not complete.")

    except Exception as error:
        print(f"[WARNING] Target discovery failed: {error}")

    # 4. Adaptive Attacker
    print_section("ADAPTIVE ATTACKER")

    attacker = None
    attacker_result = None
    attacker_success = False

    if discovery_success and (5000, "HTTP") in verified_services:
        try:
            attacker = AttackEngine()
            attacker.select_strategy()
            attacker.start_attempt(TARGET_URL)

            attacker_result = attacker.test_http_response(TARGET_URL)
            attacker.analyze_with_ai(attacker_result)

            if attacker_result.get("status") == "Completed":
                attacker.execute_selected_strategy(TARGET_URL)

            print(
                "[MAIN] Attacker findings collected: "
                f"{len(attacker.results)}"
            )

            attacker.complete_attempt()

            attacker_success = (
                isinstance(attacker_result, dict)
                and attacker_result.get("status") == "Completed"
            )

            if attacker_success:
                print("[SUCCESS] Attacker test completed.")
            else:
                print("[WARNING] Attacker test did not complete successfully.")

        except Exception as error:
            print(f"[WARNING] Attacker test failed: {error}")

    else:
        print("[SKIPPED] No verified HTTP service is available.")

    # 5. HTTP Security Assessment
    print_section("HTTP SECURITY ASSESSMENT")

    findings = []
    assessment_id = None
    http_assessment_success = False

    try:
        checker = HTTPSecurityChecker()
        findings = checker.check_security(TARGET_URL)
        assessment_id = checker.assessment_id

        http_assessment_success = (
            checker.status == "Completed"
            and assessment_id is not None
        )

        if http_assessment_success:
            print(f"[SUCCESS] Assessment ID: {assessment_id}")
            print(f"[SUCCESS] Findings collected: {len(findings)}")
        else:
            print("[WARNING] HTTP security assessment did not complete.")

    except Exception as error:
        print(f"[ERROR] HTTP assessment failed: {error}")

    # 6. Save Attacker Results
    print_section("SAVE ATTACKER RESULTS")

    if (
        attacker is not None
        and attacker.results
        and assessment_id is not None
    ):
        try:
            saved_count = database.save_attacker_results(
                results=attacker.results,
                target_ip=TARGET_IP,
                assessment_id=assessment_id
            )

            print(f"[MAIN] Attacker results saved: {saved_count}")

        except Exception as error:
            print(f"[WARNING] Could not save attacker results: {error}")
    else:
        print(
            "[INFO] Attacker results not saved because "
            "the results or assessment ID is unavailable."
        )

    # 7. Adaptive Defender
    print_section("ADAPTIVE DEFENDER")

    defense_result = None

    if http_assessment_success:
        try:
            defender = DefenderEngine()
            defense_result = defender.create_defense_plan(assessment_id)

        except Exception as error:
            print(f"[WARNING] Defense planning failed: {error}")
    else:
        print("[SKIPPED] No completed HTTP assessment is available.")

    # 8. Defense Learning Engine
    print_section("DEFENSE LEARNING ENGINE")

    learning_result = None

    if http_assessment_success and assessment_id is not None:
        try:
            learning = DefenseLearning()

            connection = database.connect()

            try:
                cursor = connection.cursor()

                cursor.execute("""
                    SELECT assessment_id
                    FROM assessments
                    WHERE target_ip = ?
                      AND status = 'Completed'
                      AND assessment_id != ?
                    ORDER BY id DESC
                    LIMIT 1
                """, (TARGET_IP, assessment_id))

                previous_row = cursor.fetchone()

            finally:
                connection.close()

            if previous_row:
                previous_assessment_id = previous_row[0]

                print(
                    f"[MAIN] Previous assessment: "
                    f"{previous_assessment_id}"
                )
                print(
                    f"[MAIN] Current assessment: {assessment_id}"
                )

                learning_result = learning.learn_from_assessments(
                    previous_assessment_id,
                    assessment_id
                )

                if learning_result is not None:
                    print(
                        "[LEARNING] Comparison and learning "
                        "processing finished."
                    )

            else:
                print(
                    "[LEARNING] No previous completed assessment "
                    "was found for this target. A baseline is needed."
                )

        except Exception as error:
            print(
                f"[WARNING] Defense Learning Engine failed: {error}"
            )

    else:
        print(
            "[SKIPPED] Learning requires a completed HTTP assessment."
        )

    # 9. Defense Prioritizer
    print_section("DEFENSE PRIORITIZER")

    priority_result = None

    if http_assessment_success:
        try:
            prioritizer = DefensePrioritizer()
            priority_result = prioritizer.prioritize(assessment_id)

        except Exception as error:
            print(f"[WARNING] Defense prioritization failed: {error}")
    else:
        print("[SKIPPED] No completed assessment to prioritize.")


    # 10. AI Decision Engine
    print_section("AI DECISION ENGINE")

    ai_results = []

    if priority_result is not None:
        try:
            ai_engine = AIDecisionEngine()

            ranked_actions = priority_result.get(
                "ranked_actions", []
            )

            if not ranked_actions:
                print("[AI ENGINE] No prioritized actions available.")

            for action in ranked_actions:
                check_name = action.get(
                    "check",
                    action.get("check_name", "Unknown")
                )

                current_status = action.get(
                    "current_status",
                    action.get("status", "Unknown")
                )

                # Severity is not currently provided by the
                # Defender, so do not treat priority as severity.
                severity = action.get("severity", "Unknown")

                priority = action.get("priority", "Review")

                finding_text = action.get("reason", "")
                recommended_action = action.get(
                    "action",
                    "Review the finding and validate it."
                )

                learning_outcome = action.get(
                    "learning_outcome",
                    "No history"
                )

                learning_note = action.get(
                    "learning_note",
                    "No previous learning information."
                )

                ai_input = {
                    "check": check_name,
                    "finding": finding_text,
                    "severity": severity,
                    "status": current_status,
                    "priority": priority,
                    "change": learning_outcome,
                    "learning_note": learning_note,
                    "recommended_action": recommended_action
                }

                decision = ai_engine.analyze_result(ai_input)
                ai_results.append(decision)

            print(
                f"\n[AI ENGINE] Decisions generated: "
                f"{len(ai_results)}"
            )

        except Exception as error:
            print(
                f"[WARNING] AI decision analysis failed: {error}"
            )

    else:
        print("[SKIPPED] No prioritized actions are available.")


# 11. Quantum Shield
    print_section("QUANTUM SHIELD")

    quantum_result = None

    try:
        quantum = QuantumAssessment()
        quantum_result = quantum.assess("Modern")

    except Exception as error:
        print(f"[WARNING] Quantum assessment failed: {error}")

    # 12. Final Security Assessment
    print_section("FINAL SECURITY ASSESSMENT")

    print(f"Target IP: {TARGET_IP}")
    print(f"Target URL: {TARGET_URL}")
    print(f"Assessment ID: {assessment_id or 'Not created'}")

    print(
        "Target Discovery: "
        f"{'Completed' if discovery_success else 'Failed or incomplete'}"
    )

    print(
        "Attacker Test: "
        f"{'Completed' if attacker_success else 'Failed, skipped, or incomplete'}"
    )

    print(
        "HTTP Assessment: "
        f"{'Completed' if http_assessment_success else 'Failed or incomplete'}"
    )

    print(f"HTTP Findings Recorded: {len(findings)}")

    if defense_result is not None:
        print(
            "Defensive Actions: "
            f"{defense_result.get('recommended_actions', 0)}"
        )
    else:
        print("Defensive Actions: Not generated")

    if priority_result is not None:
        print(
            "Prioritized Actions: "
            f"{priority_result.get('total_actions', 0)}"
        )
    else:
        print("Prioritized Actions: Not generated")

    print(f"Defense AI Decisions: {len(ai_results)}")

    if attacker_result is not None:
        print(
            "Attacker HTTP Result: "
            f"{attacker_result.get('finding', 'Unknown')}"
        )

    if attacker is not None and attacker.current_strategy:
        print(f"Next Selected Strategy: {attacker.current_strategy}")
    else:
        print("Next Selected Strategy: Not available")

    if quantum_result is not None:
        print(
            "Quantum Readiness: "
            f"{quantum_result.get('status', 'Unknown')}"
        )

        print(
            "Quantum Readiness Demonstration Score: "
            f"{quantum_result.get('readiness_score', 'Not available')}/100"
        )

        print(
            "Note: This is a preliminary demonstration, "
            "not a live cryptographic scan."
        )
    else:
        print("Quantum Readiness: Assessment unavailable")

    print("\n[INFO] Tests are intended for authorized targets only.")
    print(
        "[INFO] The program generates recommendations; "
        "it does not automatically modify the target."
    )
    print("[INFO] The attacker currently performs a basic HTTP response check.")
    print("[INFO] AI decisions use rules and should not be described as trained ML.")

    print("\n" + "=" * 55)
    print(" WORKFLOW FINISHED")
    print("=" * 55)


if __name__ == "__main__":
    main()

