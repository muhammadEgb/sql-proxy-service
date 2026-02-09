USE sql_proxy;

INSERT INTO customers (name, email, phone) VALUES
('Cristiano Ronaldo', 'cr7@gmail.com','0512345601'),
('Lionel Messi', 'messi@gmail.com','0512345602'),
('Lionel Messi', 'messi@gmail.com','0512345603');

INSERT INTO orders (customer_id, amount) VALUES
(1, 99),
(2, 9),
(2, 90),
(3, 49);
