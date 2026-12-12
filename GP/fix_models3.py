with open('C:/Users/User/Desktop/GP/src/autonomous_soc/core/models.py', 'r') as f:
    content = f.read()

old_block = '''    dry_run: bool = True


class ApprovalDecision(BaseModel):'''

new_block = '''    dry_run: bool = True
    approval_status: str | None = None
    approver: str | None = None
    executed_at: datetime | None = None
    rollback_info: dict[str, Any] | None = None


class ApprovalDecision(BaseModel):'''

if old_block in content:
    content = content.replace(old_block, new_block)
    with open('C:/Users/User/Desktop/GP/src/autonomous_soc/core/models.py', 'w') as f:
        f.write(content)
    print('Fixed!')
else:
    print('Pattern not found!')
    # Debug
    import re
    match = re.search(r'dry_run: bool = True', content)
    if match:
        print(f'Found dry_run at position {match.start()}')
    else:
        print('No dry_run field found')