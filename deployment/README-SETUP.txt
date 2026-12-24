Mantra-X - first-run setup
==========================

1. The installer registers the MantraXApi Windows service automatically
   (you will see a Windows UAC prompt). It starts on boot and serves
   http://localhost:8123.

2. Configuration keys were NOT bundled. A template was created at:
       %ProgramData%\Mantra-X\.env
   Open it and fill in your own:
     OPENROUTER_API_KEY      (AI analysis layer)
     VIRUSTOTAL_API_KEY      (threat-intelligence layer)
     GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET   (only for the Gmail monitor;
       register redirect URI http://localhost:8123/auth/google/callback)
   Then restart the service:
       Restart-Service MantraXApi        (in an elevated PowerShell)

3. Open Mantra-X from the Start menu, or visit http://localhost:8123
   in your browser. API health: http://localhost:8123/api/health

4. Uninstalling removes the program and service but deliberately keeps
   %ProgramData%\Mantra-X (.env, database, logs) so nothing is lost.
