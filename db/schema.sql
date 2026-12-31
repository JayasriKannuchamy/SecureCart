CREATE TABLE accounts (
  id uuid PRIMARY KEY,
  handle text NOT NULL UNIQUE,
  pass_hash text NOT NULL,
  encrypted_seed text NOT NULL,
  enrolled boolean NOT NULL DEFAULT false,
  last_step bigint NOT NULL DEFAULT -1,
  role text NOT NULL DEFAULT 'customer' CHECK (role IN ('customer','staff'))
);
CREATE TABLE sessions (
  digest text PRIMARY KEY,
  account_id uuid NOT NULL REFERENCES accounts(id),
  phase text NOT NULL CHECK (phase IN ('challenge','active')),
  expires_at bigint NOT NULL,
  touched_at bigint NOT NULL
);
CREATE INDEX sessions_user ON sessions(account_id);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE TABLE limits (
  bucket text PRIMARY KEY, ends_at bigint NOT NULL, hits integer NOT NULL
);
CREATE INDEX limits_expiry ON limits(ends_at);
CREATE TABLE products (
  id integer PRIMARY KEY, name text NOT NULL, detail text NOT NULL,
  price_cents integer NOT NULL CHECK(price_cents > 0)
);
INSERT INTO products VALUES
 (1,'Grid notebook','A5 • Dot grid • 160 pages',24000),
 (2,'Brass bookmark','Solid brass • Brushed finish',18500),
 (3,'Canvas pouch','Cotton canvas • Zipper closure',39000);
CREATE TABLE cart (
  account_id uuid NOT NULL REFERENCES accounts(id),
  product_id integer NOT NULL REFERENCES products(id),
  quantity integer NOT NULL CHECK(quantity BETWEEN 1 AND 20),
  PRIMARY KEY(account_id,product_id)
);
CREATE TABLE orders (
  id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES accounts(id),
  total_cents integer NOT NULL CHECK(total_cents > 0),
  created_at bigint NOT NULL, status text NOT NULL CHECK(status IN ('placed','shipped'))
);
CREATE INDEX orders_owner ON orders(account_id,created_at);
CREATE TABLE order_items (
  order_id uuid NOT NULL REFERENCES orders(id), product_id integer NOT NULL REFERENCES products(id),
  name text NOT NULL, unit_cents integer NOT NULL CHECK(unit_cents>0),
  quantity integer NOT NULL CHECK(quantity BETWEEN 1 AND 20), PRIMARY KEY(order_id,product_id)
);
-- The runtime role cannot grant roles, edit catalog prices or rewrite order totals.
GRANT SELECT ON accounts,products,orders,order_items TO securecart_app;
GRANT INSERT (id,handle,pass_hash,encrypted_seed), UPDATE (enrolled,last_step) ON accounts TO securecart_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON sessions,limits,cart TO securecart_app;
GRANT INSERT ON orders,order_items TO securecart_app;
GRANT UPDATE(status) ON orders TO securecart_app;
