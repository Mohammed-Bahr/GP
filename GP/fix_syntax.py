import re

with open('src/autonomous_soc/llm/orchestrator.py', 'r') as f:
    content = f.read()

# Fix ]} to }] on the specific line
content = content.replace('                    ]}\n                elif isinstance(data.get("conclusion"), str):', '                    }]\n                elif isinstance(data.get("conclusion"), str):')

with open('src/autonomous_soc/llm/orchestrator.py', 'w') as f:
    f.write(content)

print('Fixed')
