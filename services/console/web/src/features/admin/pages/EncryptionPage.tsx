import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { ErrorAlert } from "@/components/alerts";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { ControlTabs } from "@/components/control-tabs";
import { DataTable, type Column } from "@/components/data-table";
import { LocalTime } from "@/components/local-time";
import { PageHeader } from "@/components/page-header";
import { RequireAccess } from "@/components/require-access";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { errorMessage } from "@/lib/api";
import { useSubmit } from "@/lib/use-submit";

import {
  cancelEncryptionBackfill,
  retireDek,
  rewrapDeks,
  rotateDek,
  startEncryptionBackfill,
  useEncryptionStatus,
  type DekRecord,
  type TableMigrationCount,
} from "../api";

export default function EncryptionPageRoute() {
  return (
    <RequireAccess allowed={(me) => me.nav.settings}>
      <EncryptionPage />
    </RequireAccess>
  );
}

function shortVersion(full: string) {
  const idx = full.lastIndexOf("/cryptoKeyVersions/");
  return idx >= 0 ? `v${full.slice(idx + "/cryptoKeyVersions/".length)}` : full;
}

function EncryptionPage() {
  const status = useEncryptionStatus();
  const queryClient = useQueryClient();

  const rotate = useSubmit(() => rotateDek(queryClient));
  const rewrap = useSubmit(() => rewrapDeks(queryClient));
  const retire = useSubmit((id: number) => retireDek(queryClient, id));
  const backfill = useSubmit(() => startEncryptionBackfill(queryClient));
  const cancel = useSubmit((taskId: string) => cancelEncryptionBackfill(queryClient, taskId));

  const onRotate = async () => {
    try {
      const dek = await rotate.run();
      toast.success(`DEK #${dek.id} is now active.`);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  const onRewrap = async () => {
    try {
      const summary = await rewrap.run();
      toast.success(`Checked ${summary.checked} DEK(s); re-wrapped ${summary.rewrapped}.`);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  const onRetire = async (dek: DekRecord) => {
    try {
      await retire.run(dek.id);
      toast.success(`Retired DEK #${dek.id}.`);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  const onStartBackfill = async () => {
    try {
      const res = await backfill.run();
      toast.success(`Started backfill task ${res.task_id} for DEK #${res.target_dek_id}.`);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  const onCancelBackfill = async (taskId: string) => {
    try {
      await cancel.run(taskId);
      toast.success(`Cancelled backfill task ${taskId}.`);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  const data = status.data;
  const isKms = data?.mode === "kms";
  const activeBackfill =
    data?.backfill_task &&
    (data.backfill_task.state === "pending" ||
      data.backfill_task.state === "running" ||
      data.backfill_task.state === "sleeping")
      ? data.backfill_task
      : null;

  const dekColumns: Column<DekRecord>[] = [
    { id: "id", header: "DEK", cell: (dek) => <span className="font-mono font-medium">#{dek.id}</span> },
    {
      id: "state",
      header: "State",
      cell: (dek) => (
        <Badge variant={dek.state === "active" ? "default" : dek.state === "decrypt_only" ? "secondary" : "outline"}>
          {dek.state}
        </Badge>
      ),
    },
    {
      id: "kek_version",
      header: "KMS Key Version",
      cell: (dek) => (
        <span className="font-mono text-xs text-muted-foreground" title={dek.kek_version_name}>
          {shortVersion(dek.kek_version_name)}
        </span>
      ),
    },
    {
      id: "rows",
      header: "Rows",
      className: "whitespace-nowrap font-mono",
      cell: (dek) => dek.row_count.toLocaleString(),
    },
    {
      id: "created",
      header: "Created",
      className: "whitespace-nowrap text-muted-foreground",
      cell: (dek) => <LocalTime value={dek.created_at} format="relative" />,
    },
    {
      id: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "whitespace-nowrap",
      cell: (dek) => (
        <div className="flex justify-end">
          {dek.state === "decrypt_only" && (
            <ConfirmDialog
              title={`Retire DEK #${dek.id}?`}
              description="Once retired, this DEK can no longer be used for decryption. Retirement is only allowed when 0 rows reference it."
              confirmLabel="Retire"
              onConfirm={() => onRetire(dek)}
              trigger={
                <Button variant="secondary" size="sm" disabled={dek.row_count > 0 || retire.pending}>
                  Retire
                </Button>
              }
            />
          )}
        </div>
      ),
    },
  ];

  const tableColumns: Column<TableMigrationCount>[] = [
    { id: "table", header: "Table", cell: (row) => <span className="font-mono text-sm">{row.table}</span> },
    {
      id: "legacy",
      header: "Legacy AR",
      className: "font-mono",
      cell: (row) => row.legacy_rows.toLocaleString(),
    },
    {
      id: "old_v2",
      header: "Older DEKs",
      className: "font-mono",
      cell: (row) => row.non_active_v2_rows.toLocaleString(),
    },
    {
      id: "active_v2",
      header: "Active DEK",
      className: "font-mono",
      cell: (row) => row.active_v2_rows.toLocaleString(),
    },
  ];

  return (
    <>
      <ControlTabs />
      <PageHeader title="Database Encryption" />
      <p className="mb-4 text-sm text-muted-foreground">
        Manage Cloud KMS / Cloud HSM envelope encryption, DEK rotation, and online re-encryption.
      </p>

      {status.error && <ErrorAlert className="mb-4">{errorMessage(status.error)}</ErrorAlert>}

      {data && (
        <div className="space-y-6">
          <div className="rounded-lg border bg-card p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium">Mode</span>
                  <Badge variant={isKms ? "default" : "secondary"}>
                    {isKms ? "Google Cloud KMS" : "Local Env Key (Legacy)"}
                  </Badge>
                  {data.kms_healthy === true && <Badge variant="outline">KMS Healthy</Badge>}
                  {data.kms_healthy === false && <Badge variant="destructive">KMS Unreachable</Badge>}
                  {data.legacy_fallback_configured && (
                    <Badge variant="outline">Legacy Fallback Mounted</Badge>
                  )}
                </div>
                {data.kms_key_name && (
                  <p className="font-mono text-xs text-muted-foreground break-all">{data.kms_key_name}</p>
                )}
                {data.kms_error && <p className="text-xs text-destructive">{data.kms_error}</p>}
              </div>

              {data.kms_key_name && (
                <div className="flex flex-wrap items-center gap-2">
                  <ConfirmDialog
                    title={data.active_dek_id ? "Rotate active DEK?" : "Mint initial DEK (#1)?"}
                    description={
                      data.active_dek_id
                        ? "This mints a new active DEK. Existing rows remain readable until backfilled."
                        : "Make sure api-rs, proxy-sync, token-broker, and company-context are all running the envelope-encryption build before enabling v2 writes."
                    }
                    confirmLabel={data.active_dek_id ? "Rotate DEK" : "Mint DEK #1"}
                    onConfirm={onRotate}
                    trigger={
                      <Button size="sm" disabled={rotate.pending || data.kms_healthy === false || Boolean(activeBackfill)}>
                        {data.active_dek_id ? "Rotate DEK" : isKms ? "Enable KMS Encryption" : "Mint Initial DEK"}
                      </Button>
                    }
                  />

                  {isKms && data.deks.length > 0 && (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={onRewrap}
                      disabled={rewrap.pending || data.kms_healthy === false}
                    >
                      Re-wrap DEKs
                    </Button>
                  )}

                  {data.active_dek_id && !activeBackfill && (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={onStartBackfill}
                      disabled={
                        backfill.pending ||
                        (data.total_legacy_rows === 0 && data.total_non_active_v2_rows === 0)
                      }
                    >
                      Start Backfill
                    </Button>
                  )}

                  {activeBackfill && (
                    <Button
                      variant="destructive"
                      size="sm"
                      onClick={() => onCancelBackfill(activeBackfill.task_id)}
                      disabled={cancel.pending}
                    >
                      Cancel Backfill
                    </Button>
                  )}
                </div>
              )}
            </div>

            {isKms && !data.active_dek_id && (
              <div className="rounded-md border border-border bg-muted/40 p-3 text-sm text-muted-foreground">
                Dual-read is active, but new writes still use the legacy format until you click{" "}
                <span className="font-medium text-foreground">Enable KMS Encryption</span> to mint DEK #1.
              </div>
            )}

            {isKms && data.active_dek_id && data.total_legacy_rows === 0 && data.legacy_fallback_configured && (
              <div className="rounded-md border border-border bg-muted/40 p-3 text-sm">
                All encrypted rows are now using Cloud KMS (0 legacy rows remaining). It is safe to set{" "}
                <code className="font-mono text-xs">encryption.legacyEnvFallback: false</code> and remove{" "}
                <code className="font-mono text-xs">IRON_CONTROL_AR_ENCRYPTION_*</code> from your deployment.
              </div>
            )}

            {data.backfill_task && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs">
                <div>
                  <span className="font-medium">Latest Backfill Task:</span>{" "}
                  <span className="font-mono">{data.backfill_task.task_id}</span>
                  {data.backfill_task.target_dek_id && (
                    <span> (target DEK #{data.backfill_task.target_dek_id})</span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant={activeBackfill ? "default" : "outline"}>{data.backfill_task.state}</Badge>
                  <span className="text-muted-foreground">
                    Updated <LocalTime value={data.backfill_task.updated_at} format="relative" />
                  </span>
                </div>
              </div>
            )}
          </div>

          <section className="space-y-3">
            <h2 className="text-base font-medium">Data Encryption Keys (DEKs)</h2>
            <DataTable
              rows={data.deks}
              columns={dekColumns}
              rowKey={(dek) => String(dek.id)}
              empty={
                isKms
                  ? "No DEKs minted yet. Click Enable KMS Encryption to create DEK #1."
                  : "KMS mode is not enabled. Set CENTAUR_KMS_KEY_NAME to enable KMS envelope encryption."
              }
            />
          </section>

          <section className="space-y-3">
            <h2 className="text-base font-medium">Migration Progress by Table</h2>
            <DataTable
              rows={data.tables}
              columns={tableColumns}
              rowKey={(row) => row.table}
              empty="No encrypted tables found."
            />
          </section>
        </div>
      )}
    </>
  );
}
