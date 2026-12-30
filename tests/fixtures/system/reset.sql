UPDATE clients SET enabled=0, disabled_reason='traffic-limit' WHERE name='alice';
UPDATE client_credentials SET enabled=0 WHERE client_name='alice';
INSERT INTO client_traffic_limits(client_name,period,limit_bytes) VALUES ('alice','daily',1024);
INSERT INTO traffic_totals(client_name,incoming_bytes) VALUES ('alice',1025);
INSERT INTO traffic_history(client_name,bucket_date,bucket_hour,incoming_bytes)
VALUES ('alice','2026-10-06',23,1025);
INSERT INTO client_traffic_limit_state(client_name,exceeded_at,exceeded_period,exceeded_bytes,reset_at)
VALUES ('alice','2026-10-06T23:59:00+03:00','2026-10-06',1025,'2026-10-07T00:00:00+03:00');
