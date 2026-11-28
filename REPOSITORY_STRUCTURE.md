# Repository scaffold
```text
CyberRange-Enterprise/
  apps/dashboard/
  apps/api/
  infrastructure/terraform/{aws,azure}/
  infrastructure/ansible/
  infrastructure/active-directory/
  infrastructure/networking/
  security/{siem,edr,identity,cloud,network,threat-intelligence}/
  detections/{sigma,yara,splunk,kql}/
  investigations/
  automation/{soar,python,powershell}/
  simulations/
  forensics/
  compliance/{iso27001,nist,ncsc-caf,cyber-essentials}/
  integrations/{shielddesk,cloudsentinel,identitysentinel,sentinel-iot}/
  evidence/
  tests/{unit,integration,security,e2e}/
  docs/adr/
  .github/workflows/
```
Each directory contains a README placeholder describing its intended purpose. No executable deployment or application code is implied. Keep raw evidence outside Git. Add .gitignore, .env.example, lockfiles, Compose and CI as the first implementation slice. Select a license only after checking ownership and dependencies.
