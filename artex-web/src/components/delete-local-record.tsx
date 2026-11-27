"use client";

import type { ReactNode } from "react";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { updateLocalTracking } from "@/hooks/use-local-tracking";

export function DeleteLocalRecord({
  command,
  title,
  description,
  trigger,
  onDeleted,
}: {
  command: { type: "deleteTask" | "deleteProfile"; id: string };
  title: string;
  description: string;
  trigger: ReactNode;
  onDeleted?: () => void;
}) {
  const t = useTranslations("localTracking");

  async function remove() {
    try {
      await updateLocalTracking(command);
      onDeleted?.();
    } catch {
      toast.error(t("saveError"));
    }
  }

  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("cancel")}</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => void remove()}>
            {t("delete")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
