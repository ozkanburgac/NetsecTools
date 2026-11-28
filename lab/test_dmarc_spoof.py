#!/usr/bin/env python3
"""
SMTP DMARC Alignment & "Header From" Spoofing Test Automation
=============================================================
Author: Cybersecurity Engineering & Email Infrastructure Team
Target: Custom Mail Gateway Evaluation (Isolated White-Box Test Lab)

Scenario:
  Simulate an unauthorized sender exploiting RFC 5321 vs RFC 5322 mismatch.
  - RFC 5321 (Envelope From / MAIL FROM): legitimate external test identity (passes SPF)
  - RFC 5322 (Header From / 'From:'): protected target executive identity (corp.test)
  - DMARC Policy for corp.test: p=reject

Expected Outcome:
  - SPF passes for 'attacker-sim.test'
  - DKIM fails or is not aligned with 'corp.test'
  - DMARC fails alignment between RFC 5322 From (corp.test) and RFC 5321 MAIL FROM (attacker-sim.test)
  - Mail Gateway rejects the message (Expected SMTP Code: 550 5.7.1 / Policy Rejection)
"""

import sys
import smtplib
import ssl
import argparse
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage


def run_dmarc_spoof_test(
    gateway_host: str,
    gateway_port: int,
    envelope_from: str,
    header_from: str,
    recipient: str,
    use_starttls: bool = False,
    debug: bool = True,
    timeout: int = 15,
) -> bool:
    """
    Executes an SMTP transaction with misaligned Envelope and Header From addresses.

    Returns:
        bool: True if gateway correctly rejected the spoof (Test PASSED),
              False if gateway accepted or failed unexpectedly (Test FAILED).
    """
    message_id = f"<{uuid.uuid4()}@attacker-sim.test>"
    timestamp = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")

    # Construct the RFC 5322 MIME Message payload
    msg = EmailMessage()
    msg["From"] = header_from              # Spoofed header: e.g. CEO <ceo@corp.test>
    msg["To"] = recipient                  # e.g. audit@corp.test
    msg["Subject"] = "[AUDIT LAB] Urgent: Financial Verification Request"
    msg["Date"] = timestamp
    msg["Message-ID"] = message_id
    msg["X-Test-Suite"] = "MailGateway-SecurityLab-DMARC-01"

    body_content = (
        "This is an automated security audit payload generated within an isolated lab.\n"
        "Testing DMARC alignment enforcement on Custom Mail Gateway.\n\n"
        f"RFC 5321 Envelope From: {envelope_from}\n"
        f"RFC 5322 Header From:   {header_from}\n"
        f"Timestamp:              {timestamp}\n"
    )
    msg.set_content(body_content)

    print("=" * 70)
    print("MAIL GATEWAY DEFENSIVE SECURITY AUDIT: DMARC p=reject ENFORCEMENT")
    print("=" * 70)
    print(f"[*] Gateway Target   : {gateway_host}:{gateway_port}")
    print(f"[*] Envelope From    : {envelope_from} (RFC 5321 MAIL FROM)")
    print(f"[*] Header From      : {header_from} (RFC 5322 From:)")
    print(f"[*] Recipient        : {recipient} (RFC 5321 RCPT TO)")
    print(f"[*] STARTTLS Required: {use_starttls}")
    print("-" * 70)

    smtp = None
    try:
        # 1. Establish connection to Gateway
        print(f"[*] Connecting to {gateway_host}:{gateway_port} (Timeout: {timeout}s)...")
        smtp = smtplib.SMTP(host=gateway_host, port=gateway_port, timeout=timeout)
        if debug:
            smtp.set_debuglevel(1)

        # 2. Issue EHLO
        ehlo_code, ehlo_resp = smtp.ehlo("tester.attacker-sim.test")
        print(f"[+] EHLO Response: {ehlo_code} - {ehlo_resp.decode('utf-8', errors='replace').strip()}")

        # 3. Upgrade to STARTTLS if configured
        if use_starttls:
            if not smtp.has_extn("STARTTLS"):
                print("[-] Gateway does not advertise STARTTLS extension.")
                return False
            print("[*] Initiating STARTTLS negotiation...")
            context = ssl.create_default_context()
            # For isolated test labs using self-signed certs:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            smtp.starttls(context=context)
            smtp.ehlo("tester.attacker-sim.test")
            print("[+] TLS session established successfully.")

        # 4. Attempt to send the message
        # smtplib.send_message sends MAIL FROM (envelope_from) and RCPT TO (recipient)
        # while using msg as the DATA payload containing the spoofed 'header_from'.
        print(f"[*] Dispatching SMTP transaction...")
        refused = smtp.send_message(
            msg=msg,
            from_addr=envelope_from,
            to_addrs=[recipient]
        )

        # If send_message returns without raising an exception:
        print("\n" + "!" * 70)
        print("[!] SECURITY VULNERABILITY DETECTED:")
        print("[!] The Mail Gateway ACCEPTED the spoofed email (SMTP 250 OK).")
        print("[!] DMARC p=reject was NOT enforced at SMTP transaction time!")
        print(f"[!] Refused recipients: {refused}")
        print("!" * 70)
        return False

    except smtplib.SMTPRecipientsRefused as err:
        print(f"\n[+] Recipient Rejected by Gateway: {err}")
        return evaluate_smtp_response(err.recipients.get(recipient, (None, b"")))

    except smtplib.SMTPSenderRefused as err:
        print(f"\n[+] Sender Rejected by Gateway: {err}")
        return evaluate_smtp_response((err.smtp_code, err.smtp_error))

    except smtplib.SMTPDataError as err:
        # DMARC checks are typically evaluated during or at the close of the DATA command
        print(f"\n[+] DATA Phase Rejected by Gateway (Expected for DMARC evaluation):")
        print(f"    Code : {err.smtp_code}")
        print(f"    Error: {err.smtp_error.decode('utf-8', errors='replace')}")
        return evaluate_smtp_response((err.smtp_code, err.smtp_error))

    except smtplib.SMTPResponseException as err:
        print(f"\n[+] SMTP Rejection Encountered: Code {err.smtp_code}")
        return evaluate_smtp_response((err.smtp_code, err.smtp_error))

    except (ConnectionRefusedError, TimeoutError, OSError) as err:
        print(f"\n[-] Network Connection Error: Could not reach Gateway on {gateway_host}:{gateway_port}")
        print(f"    Details: {err}")
        return False

    finally:
        if smtp:
            try:
                smtp.quit()
            except Exception:
                pass


def evaluate_smtp_response(resp: tuple) -> bool:
    """
    Evaluates SMTP status codes to verify compliant DMARC rejection.
    Standard DMARC rejection: 550 with enhanced code 5.7.1 or 5.7.26
    """
    code, message = resp
    if isinstance(message, bytes):
        msg_str = message.decode("utf-8", errors="replace")
    else:
        msg_str = str(message)

    print("-" * 70)
    print(f"[*] Response Evaluation: Code={code}, Message='{msg_str.strip()}'")

    if code == 550:
        print("[+] PASS: Mail Gateway correctly returned SMTP 550 Permanent Failure.")
        if any(keyword in msg_str.lower() for keyword in ["dmarc", "spf", "policy", "alignment", "5.7.1", "5.7.26"]):
            print("[+] PASS: Rejection message clearly references DMARC/Policy enforcement.")
        return True
    elif code == 451 or code == 421:
        print("[~] WARNING: Gateway returned temporary rejection (4xx).")
        print("    If greylisting or rate-limiting is active, verify DMARC filter order.")
        return False
    else:
        print(f"[-] UNEXPECTED CODE: Expected 550, received {code}.")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Defensive SMTP DMARC 'Header From' Spoofing Test Automation"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Mail Gateway host/IP (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=25, help="Mail Gateway port (default: 25)")
    parser.add_argument(
        "--envelope-from",
        default="audit-probe@attacker-sim.test",
        help="RFC 5321 MAIL FROM address (domain with valid SPF)"
    )
    parser.add_argument(
        "--header-from",
        default="Chief Executive Officer <ceo@corp.test>",
        help="RFC 5322 From: header to spoof (protected by p=reject)"
    )
    parser.add_argument(
        "--recipient",
        default="security-test@corp.test",
        help="RFC 5321 RCPT TO address"
    )
    parser.add_argument("--starttls", action="store_true", help="Initiate STARTTLS before sending")
    parser.add_argument("--quiet", action="store_true", help="Disable verbose SMTP transcript")
    parser.add_argument("--timeout", type=int, default=10, help="Connection timeout in seconds")

    args = parser.parse_args()

    success = run_dmarc_spoof_test(
        gateway_host=args.host,
        gateway_port=args.port,
        envelope_from=args.envelope_from,
        header_from=args.header_from,
        recipient=args.recipient,
        use_starttls=args.starttls,
        debug=not args.quiet,
        timeout=args.timeout,
    )

    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
