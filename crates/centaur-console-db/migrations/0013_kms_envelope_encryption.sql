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
