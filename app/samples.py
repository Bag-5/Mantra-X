"""Built-in sample e-mails for demos and quick testing."""
from __future__ import annotations

SAMPLES: list[dict[str, str]] = [
    {
        "id": "bank-suspension",
        "title": "Bank account suspension",
        "tag": "phishing",
        "text": (
            'From: "Ecobank Security Alert" <security@ecobank-verify.top>\n'
            "Reply-To: ecobank.support@mail-recovery.top\n"
            "Subject: URGENT: Your account will be suspended within 24 hours\n"
            "\n"
            "Dear Valued Customer,\n"
            "\n"
            "We detected unusual activity on your Ecobank account. For your protection, "
            "your account has been temporarily limited.\n"
            "\n"
            "To restore access immediately, please verify your identity and confirm your "
            "card number and PIN at:\n"
            "http://ecobank-secure-verify.top/login\n"
            "\n"
            "Failure to comply within 24 hours will result in permanent suspension of your account.\n"
            "\n"
            "Ecobank Security Team\n"
        ),
    },
    {
        "id": "invoice-attachment",
        "title": "Overdue invoice + attachment",
        "tag": "phishing",
        "text": (
            'From: "Accounts Payable" <billing@kwame-supplies-gh.com>\n'
            "Reply-To: finance.dept@outlook.com\n"
            "Subject: Overdue invoice #INV-20471 - final notice\n"
            "\n"
            "Hello,\n"
            "\n"
            "Please find attached invoice #INV-20471 for GHS 18,450.00 which is now overdue. "
            "Kindly review Invoice_20471.pdf.exe and confirm the bank transfer details on our portal:\n"
            "https://kwame-supplies-gh.com.secure-payments-portal.xyz/pay\n"
            "\n"
            "Payment must be made today to avoid legal action.\n"
            "\n"
            "Regards,\n"
            "Accounts Payable\n"
        ),
    },
    {
        "id": "student-portal",
        "title": "Student portal password expiry",
        "tag": "phishing",
        "text": (
            'From: "ATU ICT Support" <ict-support@atu-student-portal.xyz>\n'
            "Subject: Final warning: your student portal password expires today\n"
            "\n"
            "Dear Student,\n"
            "\n"
            "Your student portal password expires today. You must sign in and confirm your "
            "username and password to avoid deactivation of your examination results portal.\n"
            "\n"
            "Click here to continue: https://atu-portal-login.xyz/verify\n"
            "\n"
            "ATU ICT Support\n"
        ),
    },
    {
        "id": "parcel-hold",
        "title": "Parcel held at customs",
        "tag": "suspicious",
        "text": (
            'From: "DHL Express Ghana" <notifications@dhl-delivery-tracking.top>\n'
            "Subject: Your parcel is on hold - action required\n"
            "\n"
            "Dear Customer,\n"
            "\n"
            "Your parcel GH-88213 is on hold at our Accra facility due to an unpaid customs "
            "fee of GHS 120.00. Pay immediately to schedule delivery: https://bit.ly/gh-parcel-pay\n"
            "\n"
            "DHL Express\n"
        ),
    },
    {
        "id": "meeting-notes",
        "title": "Meeting follow-up from a colleague",
        "tag": "legitimate",
        "text": (
            'From: "Ama Mensah" <ama.mensah@northgate-consulting.com>\n'
            "Subject: Notes from Tuesday's operations meeting\n"
            "\n"
            "Hi team,\n"
            "\n"
            "Thanks for the productive discussion on Tuesday. I have put the action points "
            "and the updated delivery schedule in the shared document: "
            "https://www.google.com/docs/about/\n"
            "\n"
            "Please review before our next check-in on Friday at 10:00.\n"
            "\n"
            "Best regards,\n"
            "Ama Mensah\n"
            "Operations Coordinator\n"
        ),
    },
    {
        "id": "utility-receipt",
        "title": "Electricity payment receipt",
        "tag": "legitimate",
        "text": (
            'From: "Billing" <billing@accrapower.com>\n'
            "Reply-To: billing@accrapower.com\n"
            "Subject: Receipt for your October electricity payment\n"
            "\n"
            "Dear Ms. Owusu,\n"
            "\n"
            "Thank you for your payment of GHS 640.00 received on 14 October. Your receipt "
            "number is AP-99381 and your next billing date is 14 November.\n"
            "\n"
            "If you have any questions about this receipt, reply to this e-mail or call our "
            "customer line on 0302 000 000.\n"
            "\n"
            "Kind regards,\n"
            "Accra Power Billing Team\n"
        ),
    },
]
