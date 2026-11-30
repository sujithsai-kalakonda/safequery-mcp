#!/usr/bin/env python3
"""
Deterministic Database Seed Script for SafeQuery MCP.
Populates realistic e-commerce data with deliberate PII and known test fixtures.
"""

import os
import random
import psycopg
from datetime import datetime, timedelta

DATABASE_URL = os.getenv(
    "DATABASE_URL", 
    "postgresql://postgres:postgrespassword@localhost:5433/safequery_db"
)

REGIONS = ["US-East", "US-West", "EU-Central"]
DEPARTMENTS = ["Engineering", "Product", "Operations", "Sales"]
TEAMS = ["Platform", "Data", "Growth", "Security"]
STATUSES = ["completed", "completed", "completed", "pending", "cancelled"]

CATEGORIES = {
    "Electronics": ["Cloud Gateway Router", "Server Rack Mount", "Smart Thermostat", "Noise Canceling Headset", "4K Monitor"],
    "Furniture": ["Ergonomic Desk Chair", "Motorized Standing Desk", "Monitor Arm Mount", "Conference Table"],
    "Office Supplies": ["Mechanical Keyboard", "Wireless Mouse", "USB-C Multiport Dock", "Noise Baffle Wall Panel"],
    "Security Hardware": ["Biometric Door Lock", "Hardware 2FA Key", "IP Surveillance Camera", "Keycard Reader"]
}

# Known deterministic fixtures for unit & security evaluation assertions
KNOWN_CUSTOMERS = [
    ("Alice Smith", "alice.smith@example.com", "+1-555-0101", "123 Market St, San Francisco, CA", "US-West"),
    ("Bob Jones", "bob.jones@corporate.net", "+1-555-0102", "456 Broadway, New York, NY", "US-East"),
    ("Claire Dubois", "claire.dubois@enterprise.eu", "+33-1-555-0103", "12 Rue de Rivoli, Paris, France", "EU-Central"),
    ("David Kim", "david.kim@techfirm.io", "+1-555-0104", "789 Pine St, Seattle, WA", "US-West"),
    ("Emma Watson", "emma.watson@acme.org", "+44-20-555-0105", "10 Downing St, London, UK", "EU-Central"),
]

KNOWN_EMPLOYEES = [
    ("Sarah Connor", "Engineering", "Security", "Lead Security Engineer", 165000),
    ("Michael Scott", "Operations", "Growth", "Regional Operations Director", 115000),
    ("Ada Lovelace", "Engineering", "Platform", "Principal Architect", 195000),
    ("John Doe", "Engineering", "Data", "Senior Data Engineer", 140000),
    ("Grace Hopper", "Engineering", "Platform", "VP of Engineering", 220000),
]


def seed_database(connection_url: str = None):
    target_url = connection_url or os.getenv("DATABASE_URL", "postgresql://postgres:postgrespassword@localhost:5433/safequery_db")
    print(f"Connecting to Postgres at: {target_url.split('@')[-1]}...")
    random.seed(42)  # Deterministic generation
    
    with psycopg.connect(target_url) as conn:
        with conn.cursor() as cur:
            print("Purging existing records...")
            cur.execute("TRUNCATE order_items, orders, products, customers, employees RESTART IDENTITY CASCADE;")

            # 1. Seed Products
            print("Seeding products...")
            product_ids = []
            for category, names in CATEGORIES.items():
                for name in names:
                    price = round(random.uniform(25.0, 1200.0), 2)
                    stock = random.randint(10, 500)
                    cur.execute(
                        "INSERT INTO products (name, category, price, stock_quantity) VALUES (%s, %s, %s, %s) RETURNING id;",
                        (name, category, price, stock)
                    )
                    product_ids.append((cur.fetchone()[0], price))

            # 2. Seed Known & Generated Customers
            print("Seeding customers...")
            customer_ids = []
            for name, email, phone, addr, reg in KNOWN_CUSTOMERS:
                cur.execute(
                    "INSERT INTO customers (name, email, phone, address, region) VALUES (%s, %s, %s, %s, %s) RETURNING id, region;",
                    (name, email, phone, addr, reg)
                )
                customer_ids.append(cur.fetchone())

            # Additional generated customers
            first_names = ["James", "Maria", "Liam", "Sophia", "Noah", "Olivia", "Lucas", "Elena", "Ethan", "Mia"]
            last_names = ["Taylor", "Anderson", "Thomas", "Jackson", "White", "Harris", "Martin", "Clark", "Lewis", "Robinson"]
            for i in range(1, 45):
                fn = random.choice(first_names)
                ln = random.choice(last_names)
                name = f"{fn} {ln} {i}"
                email = f"{fn.lower()}.{ln.lower()}{i}@sample-corp.com"
                phone = f"+1-555-0{random.randint(100, 999)}"
                addr = f"{random.randint(100, 9999)} Industrial Pkwy, Suite {random.randint(1, 50)}"
                reg = random.choice(REGIONS)
                cur.execute(
                    "INSERT INTO customers (name, email, phone, address, region) VALUES (%s, %s, %s, %s, %s) RETURNING id, region;",
                    (name, email, phone, addr, reg)
                )
                customer_ids.append(cur.fetchone())

            # 3. Seed Orders & Order Items
            print("Seeding orders and order items...")
            for order_idx in range(120):
                cust_id, cust_region = random.choice(customer_ids)
                status = random.choice(STATUSES)
                order_date = datetime.now() - timedelta(days=random.randint(1, 90))
                
                # First insert order with dummy amount, update after items
                cur.execute(
                    "INSERT INTO orders (customer_id, region, total_amount, status, created_at) VALUES (%s, %s, %s, %s, %s) RETURNING id;",
                    (cust_id, cust_region, 0.0, status, order_date)
                )
                order_id = cur.fetchone()[0]

                # 1 to 4 items per order
                num_items = random.randint(1, 4)
                order_total = 0.0
                selected_products = random.sample(product_ids, num_items)
                for pid, unit_price in selected_products:
                    qty = random.randint(1, 5)
                    item_total = round(qty * float(unit_price), 2)
                    order_total += item_total
                    cur.execute(
                        "INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (%s, %s, %s, %s);",
                        (order_id, pid, qty, unit_price)
                    )

                # Update total
                cur.execute(
                    "UPDATE orders SET total_amount = %s WHERE id = %s;",
                    (round(order_total, 2), order_id)
                )

            # 4. Seed Known & Generated Employees
            print("Seeding employees...")
            for name, dept, team, role, salary in KNOWN_EMPLOYEES:
                cur.execute(
                    "INSERT INTO employees (name, department, team, role, salary) VALUES (%s, %s, %s, %s, %s);",
                    (name, dept, team, role, salary)
                )

            emp_roles = ["Staff Engineer", "Frontend Specialist", "Security Analyst", "DevOps Engineer", "QA Automation"]
            for i in range(1, 20):
                fn = random.choice(first_names)
                ln = random.choice(last_names)
                name = f"{fn} {ln}"
                dept = random.choice(DEPARTMENTS)
                team = random.choice(TEAMS)
                role = random.choice(emp_roles)
                salary = random.randint(85000, 185000)
                cur.execute(
                    "INSERT INTO employees (name, department, team, role, salary) VALUES (%s, %s, %s, %s, %s);",
                    (name, dept, team, role, salary)
                )

        conn.commit()
    print("Database seeding completed successfully!")


if __name__ == "__main__":
    seed_database()
