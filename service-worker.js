ALTER TABLE sales ENABLE ROW LEVEL SECURITY;
ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE debts ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment_requests ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.jwt_tenant_id() RETURNS UUID LANGUAGE sql STABLE AS $$
  SELECT NULLIF(auth.jwt() ->> 'tenant_id', '')::UUID;
$$;
CREATE OR REPLACE FUNCTION public.jwt_role() RETURNS TEXT LANGUAGE sql STABLE AS $$
  SELECT COALESCE(auth.jwt() ->> 'app_role', 'staff');
$$;

CREATE POLICY sales_iso ON sales FOR ALL USING (tenant_id = public.jwt_tenant_id()) WITH CHECK (tenant_id = public.jwt_tenant_id());
CREATE POLICY prod_iso  ON products FOR ALL USING (tenant_id = public.jwt_tenant_id()) WITH CHECK (tenant_id = public.jwt_tenant_id());
CREATE POLICY debt_iso  ON debts FOR ALL USING (tenant_id = public.jwt_tenant_id()) WITH CHECK (tenant_id = public.jwt_tenant_id());
CREATE POLICY audit_iso ON audit_logs FOR ALL USING (tenant_id = public.jwt_tenant_id()) WITH CHECK (tenant_id = public.jwt_tenant_id());

CREATE POLICY pay_sel ON payment_requests FOR SELECT USING (tenant_id = public.jwt_tenant_id() OR public.jwt_role() = 'super_admin');
CREATE POLICY pay_ins ON payment_requests FOR INSERT WITH CHECK (tenant_id = public.jwt_tenant_id());
CREATE POLICY pay_upd ON payment_requests FOR UPDATE USING (public.jwt_role() = 'super_admin') WITH CHECK (public.jwt_role() = 'super_admin');

CREATE UNIQUE INDEX IF NOT EXISTS uq_pay_ref ON payment_requests (reference_number);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sales_idem ON sales (tenant_id, idempotency_key);
