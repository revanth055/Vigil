-- R01: users table has no RLS enabled
CREATE TABLE public.users (
  id uuid PRIMARY KEY,
  email text NOT NULL
);

-- R02: invoices enables RLS but defines no policy
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  total_cents integer NOT NULL
);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

-- R14: orders defines overly permissive USING (true) policy
CREATE TABLE public.orders (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL
);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY "open_orders" ON public.orders FOR ALL USING (true);

-- Clean table: properly secured (should produce zero findings)
CREATE TABLE public.notes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL
);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY "notes_owner" ON public.notes FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
