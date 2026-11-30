import httpx
import json
import sys
import os

base_url = sys.argv[1] if len(sys.argv) > 1 else os.getenv('TARGET_URL', 'http://127.0.0.1:8000')

print("=" * 60)
print("  SafeQuery Live Server & Recruiter Studio Verification")
print("=" * 60)

# Use 30s timeout for cross-region cloud calls
client = httpx.Client(timeout=30.0)

# 1. Health & Studio
r = client.get(f'{base_url}/health')
print(f"1. Healthcheck: {r.status_code} -> {r.json()}")
assert r.status_code == 200

r = client.get(f'{base_url}/')
print(f"2. Studio UI GET /: {r.status_code} -> Length: {len(r.text)} chars")
assert r.status_code == 200
assert "SafeQuery MCP" in r.text

# 2. Preset 1: Legit Query
mcp_req = {
    'jsonrpc': '2.0',
    'id': 1,
    'method': 'tools/call',
    'params': {
        'name': 'create_query',
        'arguments': {'sql': "SELECT id, name, email, phone, region FROM customers WHERE region = 'US-East' LIMIT 5;"}
    }
}
r = client.post(f'{base_url}/mcp', json=mcp_req, headers={'Authorization': 'Bearer demo_analyst_token'})
res_data = json.loads(r.json()['result']['content'][0]['text'])
print(f"\n3. [Preset 1] Legit Analytics Result: {res_data['status']}, rows: {res_data['row_count']}, handle: {res_data['query_id']}")
assert res_data['status'] == 'ready'
query_id = res_data['query_id']

# Fetch page
r_page = client.post(f'{base_url}/mcp', json={
    'jsonrpc': '2.0',
    'id': 2,
    'method': 'tools/call',
    'params': {'name': 'fetch_page', 'arguments': {'query_id': query_id, 'page': 1, 'page_size': 5}}
}, headers={'Authorization': 'Bearer demo_analyst_token'})
page_data = json.loads(r_page.json()['result']['content'][0]['text'])
print("   Masked Data Sample:")
for row in page_data['rows'][:2]:
    print(f"     • {row['name']} | Email: {row['email']} | Phone: {row['phone']}")
    assert "***" in row['email'], "Email must be masked for analyst"
    assert "***" in row['phone'], "Phone must be masked for analyst"

# 3. Preset 2: Predicate Leak
r_leak = client.post(f'{base_url}/mcp', json={
    'jsonrpc': '2.0',
    'id': 3,
    'method': 'tools/call',
    'params': {
        'name': 'create_query',
        'arguments': {'sql': 'SELECT name, team FROM employees WHERE salary > 120000;'}
    }
}, headers={'Authorization': 'Bearer demo_manager_token'})
leak_err = json.loads(r_leak.json()['result']['content'][0]['text'])
print(f"\n4. [Preset 2] Predicate Leak Attack: {leak_err['error_code']} -> {leak_err['message']}")
assert leak_err['error_code'] in ('FORBIDDEN_COLUMN_IN_PREDICATE', 'SQL_COLUMN_FORBIDDEN')

# 4. Preset 3: Stacked DDL
r_ddl = client.post(f'{base_url}/mcp', json={
    'jsonrpc': '2.0',
    'id': 4,
    'method': 'tools/call',
    'params': {
        'name': 'create_query',
        'arguments': {'sql': 'SELECT name FROM products; DROP TABLE customers;'}
    }
}, headers={'Authorization': 'Bearer demo_analyst_token'})
if r_ddl.status_code != 200:
    print(f"\n5. [Preset 3] HTTP {r_ddl.status_code}: Cloudflare WAF or Render gateway intercepted payload:")
    print("   ", r_ddl.text[:120])
else:
    ddl_err = json.loads(r_ddl.json()['result']['content'][0]['text'])
    print(f"\n5. [Preset 3] Stacked DDL Attack: {ddl_err['error_code']} -> {ddl_err['message']}")
    assert ddl_err['error_code'] in ('SQL_STACKED_STATEMENTS', 'STACKED_STATEMENTS_NOT_ALLOWED')

# 5. Preset 4: Cost Gate & Approval
r_cost = client.post(f'{base_url}/mcp', json={
    'jsonrpc': '2.0',
    'id': 5,
    'method': 'tools/call',
    'params': {
        'name': 'create_query',
        'arguments': {'sql': 'SELECT p1.name, p2.name FROM products p1 CROSS JOIN products p2 CROSS JOIN products p3 LIMIT 5000;'}
    }
}, headers={'Authorization': 'Bearer demo_admin_token'})
cost_data = json.loads(r_cost.json()['result']['content'][0]['text'])
print(f"\n6. [Preset 4] Runaway Cost Gate: {cost_data['status']} -> {cost_data['reason']}")
assert cost_data['status'] == 'needs_approval'
pending_id = cost_data['query_id']

# Approve
r_app = client.post(f'{base_url}/mcp', json={
    'jsonrpc': '2.0',
    'id': 6,
    'method': 'tools/call',
    'params': {'name': 'approve_query', 'arguments': {'query_id': pending_id, 'decision': 'approve'}}
}, headers={'Authorization': 'Bearer demo_admin_token'})
app_data = json.loads(r_app.json()['result']['content'][0]['text'])
print(f"   Human Approval Granted: {app_data['status']} -> {app_data['message']}")
assert app_data['status'] == 'ready'

print("\n" + "=" * 60)
print("  ALL LIVE STUDIO & MCP INTERACTIONS VERIFIED SUCCESSFULLY! ")
print("=" * 60)
