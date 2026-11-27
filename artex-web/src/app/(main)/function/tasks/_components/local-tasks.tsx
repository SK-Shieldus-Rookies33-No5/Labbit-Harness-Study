"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { ArrowLeftIcon, PencilIcon, PlusIcon } from "lucide-react";
import { useFormatter, useTranslations } from "next-intl";
import { toast } from "sonner";

import { DeleteLocalRecord } from "@/components/delete-local-record";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { updateLocalTracking, useLocalTracking } from "@/hooks/use-local-tracking";
import {
  currentTrackingStatus,
  TRACKING_STATUSES,
  type TrackingRecords,
  type TrackingStatus,
  type TrackingTask,
} from "@/lib/local-tracking";

function TaskSheet({ records, task }: { records: TrackingRecords; task?: TrackingTask }) {
  const t = useTranslations("localTracking");
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const formId = React.useId();
  const title = t(task ? "editTask" : "create");

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const fields = {
      name: String(data.get("name")),
      goal: String(data.get("goal")),
      description: String(data.get("description")),
    };
    setSaving(true);
    try {
      if (task) {
        await updateLocalTracking({ type: "editTask", id: task.id, fields });
      } else {
        await updateLocalTracking({ type: "createTask", profileId: String(data.get("profile")) || null, fields });
      }
      setOpen(false);
    } catch {
      toast.error(t("saveError"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button size="sm" variant={task ? "outline" : "default"}>
          {task ? <PencilIcon /> : <PlusIcon />} {title}
        </Button>
      </SheetTrigger>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
          <SheetDescription>{t("trackingDescription")}</SheetDescription>
        </SheetHeader>
        <form id={formId} onSubmit={save} className="px-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor={`${formId}-name`}>{t("name")}</FieldLabel>
              <Input id={`${formId}-name`} name="name" defaultValue={task?.name} maxLength={100} required />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-goal`}>{t("goal")}</FieldLabel>
              <Textarea id={`${formId}-goal`} name="goal" defaultValue={task?.goal} maxLength={1000} required />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-description`}>{t("description")}</FieldLabel>
              <Textarea
                id={`${formId}-description`}
                name="description"
                defaultValue={task?.description}
                maxLength={4000}
              />
            </Field>
            {!task && (
              <Field>
                <FieldLabel htmlFor={`${formId}-profile`}>{t("profile")}</FieldLabel>
                <NativeSelect
                  className="w-full"
                  id={`${formId}-profile`}
                  name="profile"
                  defaultValue={records.defaultProfileId ?? ""}
                >
                  <NativeSelectOption value="">{t("noProfile")}</NativeSelectOption>
                  {records.profiles.map((profile) => (
                    <NativeSelectOption value={profile.id} key={profile.id}>
                      {profile.name} · {profile.model}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <Link href="/system/llm" className="w-fit text-sm underline">
                  {t("profiles")}
                </Link>
              </Field>
            )}
          </FieldGroup>
        </form>
        <SheetFooter className="flex-row justify-end">
          <SheetClose asChild>
            <Button variant="outline">{t("cancel")}</Button>
          </SheetClose>
          <Button form={formId} type="submit" disabled={saving}>
            {t("save")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

function TrackingStatusBadge({ status }: { status: TrackingStatus }) {
  const t = useTranslations("localTracking");
  return <Badge variant={status === "in_progress" ? "default" : "secondary"}>{t(`status.${status}`)}</Badge>;
}

export function LocalTasks() {
  const t = useTranslations("localTracking");
  const format = useFormatter();
  const { state, records } = useLocalTracking();

  return (
    <Card>
      <CardHeader className="flex flex-wrap items-start justify-between gap-3">
        <p className="text-muted-foreground text-sm">{t("trackingDescription")}</p>
        {state === "ready" && <TaskSheet records={records} />}
      </CardHeader>
      <CardContent>
        {state === "unavailable" && <p role="alert">{t("storageError")}</p>}
        {state === "loading" && <p role="status">{t("loading")}</p>}
        {state === "ready" &&
          (records.tasks.length === 0 ? (
            <p className="rounded-lg border border-dashed p-10 text-center text-muted-foreground text-sm">
              {t("emptyTasks")}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("name")}</TableHead>
                  <TableHead>{t("statusLabel")}</TableHead>
                  <TableHead>{t("profile")}</TableHead>
                  <TableHead>{t("updated")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {records.tasks.map((task) => {
                  const current = currentTrackingStatus(task);
                  return (
                    <TableRow key={task.id}>
                      <TableCell>
                        <Link
                          className="font-medium hover:underline"
                          href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                        >
                          {task.name}
                        </Link>
                      </TableCell>
                      <TableCell>
                        <TrackingStatusBadge status={current.status} />
                      </TableCell>
                      <TableCell>{task.profile?.name ?? t("noProfile")}</TableCell>
                      <TableCell>
                        <time dateTime={current.at}>
                          {format.dateTime(new Date(current.at), { dateStyle: "short", timeStyle: "short" })}
                        </time>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          ))}
      </CardContent>
    </Card>
  );
}

function StatusEditor({ task, status }: { task: TrackingTask; status: TrackingStatus }) {
  const t = useTranslations("localTracking");
  const [next, setNext] = React.useState(status);
  const [saving, setSaving] = React.useState(false);
  const id = React.useId();

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    try {
      await updateLocalTracking({ type: "setStatus", id: task.id, status: next });
    } catch {
      toast.error(t("saveError"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={save} className="flex flex-wrap items-center gap-2">
      <label htmlFor={id} className="font-medium text-sm">
        {t("statusLabel")}
      </label>
      <NativeSelect id={id} value={next} onChange={(event) => setNext(event.currentTarget.value as TrackingStatus)}>
        {TRACKING_STATUSES.map((value) => (
          <NativeSelectOption key={value} value={value}>
            {t(`status.${value}`)}
          </NativeSelectOption>
        ))}
      </NativeSelect>
      <Button type="submit" size="sm" disabled={saving || next === status}>
        {t("saveStatus")}
      </Button>
    </form>
  );
}

export function LocalTaskDetail({ id }: { id: string }) {
  const t = useTranslations("localTracking");
  const detail = useTranslations("taskDetail");
  const format = useFormatter();
  const router = useRouter();
  const { state, records } = useLocalTracking();
  const task = records.tasks.find((item) => item.id === id);
  const current = task && currentTrackingStatus(task);

  return (
    <div className="flex flex-1 flex-col gap-4">
      <header className="sticky top-0 z-10 flex flex-wrap items-center gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <Button asChild variant="ghost" size="icon" className="size-7" aria-label={detail("header.backToList")}>
          <Link href="/function/tasks">
            <ArrowLeftIcon />
          </Link>
        </Button>
        <h1 className="min-w-0 flex-1 break-words font-semibold text-sm">{task?.name ?? t("local")}</h1>
        <Badge variant="outline">{t("local")}</Badge>
        {current && <TrackingStatusBadge status={current.status} />}
      </header>
      <div className="grid gap-4 px-4 lg:px-6">
        {state === "loading" && <p role="status">{t("loading")}</p>}
        {state === "unavailable" && <p role="alert">{t("storageError")}</p>}
        {state === "ready" && !task && <p role="status">{detail("header.notFound", { id })}</p>}
        {task && current && (
          <>
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <CardTitle>{t("goal")}</CardTitle>
                  <div className="flex flex-wrap gap-2">
                    <TaskSheet records={records} task={task} />
                    <DeleteLocalRecord
                      command={{ type: "deleteTask", id }}
                      title={t("deleteTask")}
                      description={t("deleteTaskMessage")}
                      trigger={
                        <Button size="sm" variant="outline">
                          {t("deleteTask")}
                        </Button>
                      }
                      onDeleted={() => router.replace("/function/tasks")}
                    />
                  </div>
                </div>
              </CardHeader>
              <CardContent className="grid gap-4">
                <p className="whitespace-pre-wrap break-words text-sm">{task.goal}</p>
                {task.description && (
                  <div>
                    <h2 className="font-medium text-sm">{t("description")}</h2>
                    <p className="whitespace-pre-wrap break-words text-muted-foreground text-sm">{task.description}</p>
                  </div>
                )}
                <div>
                  <h2 className="font-medium text-sm">{t("profile")}</h2>
                  <p className="break-words text-muted-foreground text-sm">
                    {task.profile ? `${task.profile.name} · ${task.profile.model}` : t("noProfile")}
                  </p>
                </div>
                <StatusEditor key={`${task.id}-${task.history.length}`} task={task} status={current.status} />
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>{t("history")}</CardTitle>
              </CardHeader>
              <CardContent>
                <ol className="grid gap-2">
                  {[...task.history].reverse().map((entry, index) => (
                    <li
                      // biome-ignore lint/suspicious/noArrayIndexKey: history is append-only, so its original position is stable.
                      key={`${task.history.length - index}-${entry.at}`}
                      className="flex flex-wrap items-center gap-3 text-sm"
                    >
                      <TrackingStatusBadge status={entry.status} />
                      <time className="text-muted-foreground" dateTime={entry.at}>
                        {format.dateTime(new Date(entry.at), { dateStyle: "medium", timeStyle: "medium" })}
                      </time>
                    </li>
                  ))}
                </ol>
              </CardContent>
            </Card>
          </>
        )}
      </div>
    </div>
  );
}
