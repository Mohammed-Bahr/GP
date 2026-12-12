with open('C:/Users/User/Desktop/GP/src/autonomous_soc/core/models.py', 'r') as f:
    content = f.read()

old = '''    severity: str = "low"
    blast_radius: str = "low"
    reversible: bool = True
    idempotency_key: str = ""
    dry_run: bool = True


class ApprovalDecision(BaseModel):'''

new = '''    severity: str = "low"
    blast_radius: str = "low"
    reversible: bool = True
    idempotency_key: str = ""
    dry_run: bool = True
    approval_status: str | None = None
    approver: str | None = None
    executed_at: datetime | None = None
    rollback_info: dict[str, Any] | None = None


class ApprovalDecision(BaseModel):'''

content = content.replace(old, new)

with open('C:/Users/User/Desktop/GP/src/autonomous_soc/core/models.py', 'w') as f:
    f.write(content)

print('Fixed ProposedAction model')