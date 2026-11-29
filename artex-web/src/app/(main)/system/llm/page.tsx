"use client";

import * as React from "react";

import { PencilIcon, PlusIcon, StarIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { DeleteLocalRecord } from "@/components/delete-local-record";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { updateLocalTracking, useLocalTracking } from "@/hooks/use-local-tracking";
import { type LocalProfile, PROFILE_FORMATS, type ProfileFields } from "@/lib/local-tracking";
import { cn } from "@/lib/utils";

import { HarnessProvidersPanel } from "./_components/harness-providers";

function ProfileSheet({ profile }: { profile?: LocalProfile }) {
  const t = useTranslations("localTracking");
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const formId = React.useId();
  const title = t(profile ? "editProfile" : "newProfile");

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const fields = {
      name: String(data.get("name")),
      format: data.get("format") as ProfileFields["format"],
      model: String(data.get("model")),
    };
    setSaving(true);
    try {
      await updateLocalTracking({ type: "saveProfile", id: profile?.id, fields });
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
        <Button size="sm" variant="outline">
          {profile ? <PencilIcon /> : <PlusIcon />} {title}
        </Button>
      </SheetTrigger>
      <SheetContent className="max-w-full overflow-y-auto sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
          <SheetDescription>{t("profileDescription")}</SheetDescription>
        </SheetHeader>
        <form id={formId} onSubmit={save} className="px-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor={`${formId}-name`}>{t("profileName")}</FieldLabel>
              <Input id={`${formId}-name`} name="name" defaultValue={profile?.name} maxLength={100} required />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-format`}>{t("profileFormat")}</FieldLabel>
              <NativeSelect id={`${formId}-format`} name="format" defaultValue={profile?.format ?? "other"}>
                {PROFILE_FORMATS.map((format) => (
                  <NativeSelectOption value={format} key={format}>
                    {format === "other" ? t("otherFormat") : format}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-model`}>{t("profileModel")}</FieldLabel>
              <Input id={`${formId}-model`} name="model" defaultValue={profile?.model} maxLength={150} required />
            </Field>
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

export default function LLMPage() {
  const t = useTranslations("localTracking");
  const { state, records } = useLocalTracking();

  async function makeDefault(id: string) {
    try {
      await updateLocalTracking({ type: "setDefault", id });
    } catch {
      toast.error(t("saveError"));
    }
  }

  return (
    <Tabs defaultValue="harness" className="gap-4">
      <TabsList>
        <TabsTrigger value="harness">하네스 제공자 (provider-1)</TabsTrigger>
        <TabsTrigger value="local">{t("profiles")}</TabsTrigger>
      </TabsList>
      <TabsContent value="harness">
        <HarnessProvidersPanel />
      </TabsContent>
      <TabsContent value="local">
        <div className="flex flex-1 flex-col gap-4 md:gap-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h1 className="font-semibold text-xl tracking-tight">{t("profiles")}</h1>
              <p className="text-muted-foreground text-sm">{t("profileDescription")}</p>
            </div>
            {state === "ready" && <ProfileSheet />}
          </div>
          {state === "unavailable" && <p role="alert">{t("storageError")}</p>}
          {state === "loading" && <p role="status">{t("loading")}</p>}
          {state === "ready" && records.profiles.length === 0 && (
            <div className="rounded-lg border border-dashed p-10 text-center text-muted-foreground text-sm">
              {t("emptyProfiles")}
            </div>
          )}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {records.profiles.map((profile) => {
              const isDefault = records.defaultProfileId === profile.id;
              return (
                <Card key={profile.id} className={cn("gap-0 py-4", isDefault && "border-amber-400/50 bg-amber-400/5")}>
                  <CardContent className="grid gap-3 px-4">
                    <div className="flex items-start gap-2">
                      <StarIcon
                        aria-hidden="true"
                        className={cn(
                          "mt-0.5 size-4 shrink-0",
                          isDefault ? "fill-amber-400 text-amber-400" : "text-muted-foreground",
                        )}
                      />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h2 className="break-all font-medium text-sm">{profile.name}</h2>
                          <Badge variant="outline">
                            {profile.format === "other" ? t("otherFormat") : profile.format}
                          </Badge>
                          {isDefault && <Badge variant="secondary">{t("defaultProfile")}</Badge>}
                        </div>
                        <code className="mt-1 block break-all text-muted-foreground text-xs">{profile.model}</code>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <ProfileSheet profile={profile} />
                      {!isDefault && (
                        <Button size="sm" variant="outline" onClick={() => void makeDefault(profile.id)}>
                          {t("setDefault")}
                        </Button>
                      )}
                      <DeleteLocalRecord
                        command={{ type: "deleteProfile", id: profile.id }}
                        title={t("deleteProfile")}
                        description={t("deleteProfileMessage")}
                        trigger={
                          <Button size="icon-sm" variant="outline" aria-label={t("deleteProfile")}>
                            <Trash2Icon className="text-destructive" />
                          </Button>
                        }
                      />
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </div>
      </TabsContent>
    </Tabs>
  );
}
