import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { useStore } from "../store";
import type { components } from "../schema";

type Protections = components["schemas"]["Protections"];
type Libraries = components["schemas"]["LibraryProtections"][];

function Checks({ checks }: { checks: Protections["checks"] }) {
  const { t } = useTranslation();
  return (
    <>
      {checks.length === 0 && t("protections.empty")}
      {checks.map(check => (
        <div key={check.id}>
          <strong>{check.name}</strong>
          <span className={check.status}>{t(`protections.${check.status}`)}</span>
          <div className="dim">{check.detail}</div>
        </div>
      ))}
    </>
  );
}

export function ProtectionsPanel() {
  const { t } = useTranslation();
  const { info, pkg } = useStore();
  // an APK that is open as a whole has no executable of its own: its native libraries are shown
  const wholePackage = !!pkg && pkg.current === null;
  const [response, setResponse] = useState<{
    info: typeof info;
    whole: boolean;
    result: Protections | Libraries | Error;
  }>();
  useEffect(() => {
    let active = true;

    if (info) {
      const request: Promise<Protections | Libraries> = wholePackage ? api.packageProtections() : api.protections();
      request.then(
        data => {
          if (active) setResponse({ info, whole: wholePackage, result: data });
        },
        error => {
          if (active)
            setResponse({
              info,
              whole: wholePackage,
              result: error instanceof Error ? error : new Error(String(error)),
            });
        },
      );
    }
    return () => {
      active = false;
    };
  }, [info, wholePackage]);

  if (!info) return null;
  const result = response?.info === info && response.whole === wholePackage ? response.result : undefined;
  if (!result) return <p className="dim">{t("protections.loading")}</p>;
  if (result instanceof Error) return <p role="alert">{result.message}</p>;
  if (Array.isArray(result)) {
    return (
      <div className="protections">
        {result.length === 0 && t("protections.noLibraries")}
        {result.map(lib => (
          <section key={lib.name}>
            <h4 title={lib.name}>{lib.name}</h4>
            {lib.protections ? <Checks checks={lib.protections.checks} /> : <p role="alert">{lib.error}</p>}
          </section>
        ))}
      </div>
    );
  }
  return (
    <div className="protections">
      <Checks checks={result.checks} />
    </div>
  );
}
