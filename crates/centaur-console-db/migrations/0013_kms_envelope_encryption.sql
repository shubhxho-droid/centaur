CREATE TABLE IF NOT EXISTS public.data_encryption_keys (
    id                 bigserial PRIMARY KEY,
    key_uid            uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    kek_resource_name  text NOT NULL,
    kek_version_name   text NOT NULL,
    wrapped_dek        bytea NOT NULL,
    state              text NOT NULL CHECK (state IN ('active', 'decrypt_only', 'retired')),
    created_by_user_id bigint REFERENCES public.users(id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    rotated_at         timestamptz,
    retired_at         timestamptz
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_data_encryption_keys_single_active
    ON public.data_encryption_keys ((true))
    WHERE state = 'active';

-- Immutable per-row AAD identity (`secret_uid`) and relational DEK reference
-- (`encryption_dek_id`) on every table that stores encrypted secrets.
ALTER TABLE public.secret_sources
    ADD COLUMN IF NOT EXISTS secret_uid uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN IF NOT EXISTS encryption_dek_id bigint REFERENCES public.data_encryption_keys(id) ON DELETE RESTRICT;

ALTER TABLE public.oauth_apps
    ADD COLUMN IF NOT EXISTS secret_uid uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN IF NOT EXISTS encryption_dek_id bigint REFERENCES public.data_encryption_keys(id) ON DELETE RESTRICT;

ALTER TABLE public.broker_credentials
    ADD COLUMN IF NOT EXISTS secret_uid uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN IF NOT EXISTS encryption_dek_id bigint REFERENCES public.data_encryption_keys(id) ON DELETE RESTRICT;

ALTER TABLE public.bots
    ADD COLUMN IF NOT EXISTS secret_uid uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN IF NOT EXISTS encryption_dek_id bigint REFERENCES public.data_encryption_keys(id) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS idx_secret_sources_encryption_dek_id
    ON public.secret_sources (encryption_dek_id)
    WHERE encryption_dek_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_oauth_apps_encryption_dek_id
    ON public.oauth_apps (encryption_dek_id)
    WHERE encryption_dek_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_broker_credentials_encryption_dek_id
    ON public.broker_credentials (encryption_dek_id)
    WHERE encryption_dek_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_bots_encryption_dek_id
    ON public.bots (encryption_dek_id)
    WHERE encryption_dek_id IS NOT NULL;

-- Reject any write that references a retired DEK at the database boundary.
CREATE OR REPLACE FUNCTION public.reject_retired_encryption_dek()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    dek_state text;
BEGIN
    IF NEW.encryption_dek_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT state INTO dek_state
    FROM public.data_encryption_keys
    WHERE id = NEW.encryption_dek_id;
    IF dek_state = 'retired' THEN
        RAISE EXCEPTION 'cannot write secret using retired DEK %', NEW.encryption_dek_id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_secret_sources_reject_retired_dek ON public.secret_sources;
CREATE TRIGGER trg_secret_sources_reject_retired_dek
    BEFORE INSERT OR UPDATE OF encryption_dek_id ON public.secret_sources
    FOR EACH ROW EXECUTE FUNCTION public.reject_retired_encryption_dek();

DROP TRIGGER IF EXISTS trg_oauth_apps_reject_retired_dek ON public.oauth_apps;
CREATE TRIGGER trg_oauth_apps_reject_retired_dek
    BEFORE INSERT OR UPDATE OF encryption_dek_id ON public.oauth_apps
    FOR EACH ROW EXECUTE FUNCTION public.reject_retired_encryption_dek();

DROP TRIGGER IF EXISTS trg_broker_credentials_reject_retired_dek ON public.broker_credentials;
CREATE TRIGGER trg_broker_credentials_reject_retired_dek
    BEFORE INSERT OR UPDATE OF encryption_dek_id ON public.broker_credentials
    FOR EACH ROW EXECUTE FUNCTION public.reject_retired_encryption_dek();

DROP TRIGGER IF EXISTS trg_bots_reject_retired_dek ON public.bots;
CREATE TRIGGER trg_bots_reject_retired_dek
    BEFORE INSERT OR UPDATE OF encryption_dek_id ON public.bots
    FOR EACH ROW EXECUTE FUNCTION public.reject_retired_encryption_dek();
