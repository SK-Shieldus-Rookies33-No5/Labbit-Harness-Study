import { getTranslations } from "next-intl/server";

const repository = "https://github.com/SK-Shieldus-Rookies33-No5/Labbit-Harness-Study";
const files = `${repository}/blob/main`;
const upstreamNotice =
  "https://github.com/bdg9412/artex-ko-plus/blob/556495c52ce724f02858b02d0efd61af93dcac1b/README.md#라이선스와-면책";

export default async function LicensesPage() {
  const t = await getTranslations("Aegis.license");

  return (
    <section aria-labelledby="licenses-title" className="mx-auto w-full max-w-3xl space-y-5">
      <h1 id="licenses-title" className="font-semibold text-2xl tracking-tight">
        {t("title")}
      </h1>
      <p>{t("attribution")}</p>
      <p>{t("terms")}</p>
      <ul className="list-disc space-y-2 pl-5 [&_a]:underline [&_a]:underline-offset-4">
        <li>
          <a href={repository}>{t("source")}</a>
        </li>
        <li>
          <a href={upstreamNotice}>{t("upstream")}</a>
        </li>
        <li>
          <a href={`${files}/artex-web/NOTICE.md`}>{t("mainNotice")}</a>
        </li>
        <li>
          <a href={`${files}/web/NOTICE.md`}>{t("archiveNotice")}</a>
        </li>
        <li>
          <a href={`${files}/web/LICENSE`}>GNU AGPL-3.0</a>
        </li>
        <li>
          <a href={`${files}/web/licenses/studio-admin-MIT.txt`}>Studio Admin · MIT</a>
        </li>
        <li>
          <a href={`${files}/web/licenses/shadcn-ui-MIT.txt`}>shadcn/ui · MIT</a>
        </li>
      </ul>
    </section>
  );
}
