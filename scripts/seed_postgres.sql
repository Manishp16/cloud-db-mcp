CREATE TABLE IF NOT EXISTS customers (
    id SERIAL PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    api_key TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS orders (
    id SERIAL PRIMARY KEY,
    customer_id INT NOT NULL REFERENCES customers(id),
    status TEXT NOT NULL,
    amount_usd NUMERIC(10, 2) NOT NULL,
    notes TEXT,
    created_at TIMESTAMP DEFAULT NOW()
);

-- Seed 1,000 customers with realistic fake PII & tokens
INSERT INTO customers (full_name, email, phone, api_key)
SELECT
    'User ' || g,
    'user' || g || '@example-corp.in',
    '+91-98765' || LPAD((g % 100000)::TEXT, 5, '0'),
    'sk_live_demo_' || MD5(g::TEXT)
FROM generate_series(1, 1000) AS g;

-- Seed 50,000 orders (DELIBERATELY missing index on customer_id for EXPLAIN demo!)
INSERT INTO orders (customer_id, status, amount_usd, notes)
SELECT
    (g % 1000) + 1,
    CASE WHEN g % 10 = 0 THEN 'DELETE_REQUESTED'
         WHEN g % 3 = 0 THEN 'PAID'
         ELSE 'PENDING' END,
    ROUND((RANDOM() * 500 + 10)::NUMERIC, 2),
    'Order batch #' || (g % 50)
FROM generate_series(1, 50000) AS g;

ANALYZE customers;
ANALYZE orders;