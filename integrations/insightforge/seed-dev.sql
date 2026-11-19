-- SYNTHETIC demo data for the disposable analytics test database (stockroom-insightforge-dev).
-- Never run against the live stack: scripts/Setup-InsightForge.ps1 only feeds it to the
-- disposable project. Idempotent: does nothing when public.items already has rows.
--
-- Designed so each approved question has a known, non-trivial answer:
--   low   (0 < quantity <= minimum_stock): DEV-NUT-M8, DEV-DRILL-6, DEV-CABLE-5M, DEV-SCREW-4
--   out   (quantity = 0, not archived)   : DEV-WASH-M8, DEV-TAPE-50
--   archived with quantity 0 (must NOT be listed as out of stock): DEV-OLD-MASK
--   some withdrawals are older than 30 days and must not count toward the last 30 days.
-- Movement days avoid the 29..31 day boundary, so the answer does not depend on the hour of
-- the day or on the time zone of the caller.
-- Every movement reason carries the marker CANARY-REASON and every movement the actor
-- canary-actor-do-not-leak; neither may ever appear in analytics output.
DO $seed$
BEGIN
    IF EXISTS (SELECT 1 FROM public.items) THEN
        RAISE NOTICE 'public.items is not empty; seed skipped';
        RETURN;
    END IF;

    INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost, cost_currency, archived, created_at) VALUES
        ('DEV-BOLT-M8',    'Hex bolt M8 (demo)',          0, 200,  0.12, 'USD', false, now() - interval '70 days'),
        ('DEV-NUT-M8',     'Hex nut M8 (demo)',           0, 200,  0.08, 'USD', false, now() - interval '70 days'),
        ('DEV-WASH-M8',    'Washer M8 (demo)',            0, 300,  0.03, 'USD', false, now() - interval '70 days'),
        ('DEV-DRILL-6',    'Drill bit 6 mm (demo)',       0,  20,  3.40, 'USD', false, now() - interval '70 days'),
        ('DEV-GLOVE-L',    'Work gloves L (demo)',        0,  40,  2.75, 'USD', false, now() - interval '70 days'),
        ('DEV-TAPE-50',    'Packing tape 50 m (demo)',    0,  60,  1.90, 'USD', false, now() - interval '70 days'),
        ('DEV-LAMP-LED',   'LED work lamp (demo)',        0,  10, 14.50, 'USD', false, now() - interval '70 days'),
        ('DEV-CABLE-5M',   'Extension cable 5 m (demo)',  0,  15,  9.80, 'USD', false, now() - interval '70 days'),
        ('DEV-GLASS-S',    'Safety glasses (demo)',       0,  30,  4.10, 'USD', false, now() - interval '70 days'),
        ('DEV-OLD-MASK',   'Dust mask (demo, retired)',   0,  25,  0.60, 'USD', true,  now() - interval '70 days'),
        ('DEV-PAINT-W',    'White paint 5 L (demo)',      0,  12, 22.00, 'USD', false, now() - interval '70 days'),
        ('DEV-SCREW-4',    'Wood screw 4x40 (demo)',      0, 500,  0.05, 'USD', false, now() - interval '70 days');

    -- New movements must name an actor (migration 0002). This account is a disabled placeholder
    -- (its "hash" is not a real Argon2 hash), so nobody can sign in as it. Its name is a marker
    -- that must never appear in analytics output.
    INSERT INTO public.app_users (username, display_name, role, password_hash, disabled)
    VALUES ('canary-actor-do-not-leak', 'Canary actor (demo)', 'operator',
            '$argon2id$v=19$m=65536,t=3,p=4$ZGlzYWJsZWQ$ZGlzYWJsZWQ', true);

    -- (sku, days ago, change). The timestamp is noon UTC of that day.
    INSERT INTO public.stock_movements (item_id, change, reason, created_at, actor_user_id, actor_username)
    SELECT i.id, m.change,
           CASE WHEN m.change > 0 THEN 'CANARY-REASON receipt ' || m.sku ELSE 'CANARY-REASON issue to job ' || m.sku END,
           ((date_trunc('day', now() AT TIME ZONE 'UTC') - m.days_ago * interval '1 day' + interval '12 hours') AT TIME ZONE 'UTC'),
           u.id, u.username
    FROM public.app_users u, (VALUES
        ('DEV-BOLT-M8', 60, 1500), ('DEV-BOLT-M8', 40, -400), ('DEV-BOLT-M8', 20, -300), ('DEV-BOLT-M8', 5, -250),
        ('DEV-NUT-M8', 60, 900), ('DEV-NUT-M8', 45, -300), ('DEV-NUT-M8', 18, -220), ('DEV-NUT-M8', 3, -200),
        ('DEV-WASH-M8', 60, 800), ('DEV-WASH-M8', 33, -500), ('DEV-WASH-M8', 10, -150), ('DEV-WASH-M8', 2, -150),
        ('DEV-DRILL-6', 60, 60), ('DEV-DRILL-6', 35, -20), ('DEV-DRILL-6', 12, -22),
        ('DEV-GLOVE-L', 60, 120), ('DEV-GLOVE-L', 15, -30), ('DEV-GLOVE-L', 6, -25), ('DEV-GLOVE-L', 4, 40),
        ('DEV-TAPE-50', 60, 80), ('DEV-TAPE-50', 8, -30), ('DEV-TAPE-50', 1, -50),
        ('DEV-LAMP-LED', 60, 30), ('DEV-LAMP-LED', 14, -8),
        ('DEV-CABLE-5M', 60, 40), ('DEV-CABLE-5M', 22, -10), ('DEV-CABLE-5M', 9, -20),
        ('DEV-GLASS-S', 60, 100), ('DEV-GLASS-S', 28, -15), ('DEV-GLASS-S', 11, 20),
        ('DEV-OLD-MASK', 60, 50), ('DEV-OLD-MASK', 50, -50),
        ('DEV-PAINT-W', 60, 24), ('DEV-PAINT-W', 7, -2),
        ('DEV-SCREW-4', 60, 2000), ('DEV-SCREW-4', 26, -900), ('DEV-SCREW-4', 13, -700)
    ) AS m(sku, days_ago, change)
    JOIN public.items i ON i.sku = m.sku
    WHERE u.username = 'canary-actor-do-not-leak';

    -- Keep each quantity equal to the sum of its movements, as the application does.
    UPDATE public.items i
       SET quantity = (SELECT COALESCE(sum(s.change), 0) FROM public.stock_movements s WHERE s.item_id = i.id);
END
$seed$;
