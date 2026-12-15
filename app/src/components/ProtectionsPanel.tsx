import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { useStore } from "../store";
import type { components } from "../schema";

export function ProtectionsPanel() {
  const { t } = useTranslation();
  const { info } = useStore();
  const [response, setResponse] = useState<{
    info: typeof info;
    result: components["schemas"]["Protections"] | Error;
  }>();
  useEffect(() => {
    let active = true;

    if (info) {
      api.protections().then(
        data => {
          if (active) setResponse({ info, result: data });
        },
        error => {
          if (active) setResponse({ info, result: error instanceof Error ? error : new Error(String(error)) });
        },
      );
    }
    return () => {
      active = false;
    };
  }, [info]);

  if (!info) return null;
  const result = response?.info === info ? response.result : undefined;
  if (!result) return <p className="dim">{t("protections.loading")}</p>;
  if (result instanceof Error) return <p role="alert">{result.message}</p>;
  return (
    <div className="protections">
      {result.checks.length === 0 && t("protections.empty")}
      {result.checks.map(check => (
        <div key={check.id}>
          <strong>{check.name}</strong>
          <span className={check.status}>{t(`protections.${check.status}`)}</span>
          <div className="dim">{check.detail}</div>
        </div>
      ))}
    </div>
  );
}
