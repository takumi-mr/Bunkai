import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import logo from "../../src-tauri/icons/64x64.png";
import { isTauri } from "../api";
import { useStore } from "../store";

const REPO = "https://github.com/takumi-mr/Bunkai";

/** The app name, version and license, with the licenses of the bundled dependencies on request. */
export function AboutDialog() {
  const { t } = useTranslation();
  const { setAboutDialog } = useStore();
  const [version, setVersion] = useState<string | null>(null);
  const [notices, setNotices] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!isTauri) return;
    void import("@tauri-apps/api/app").then(m => m.getVersion()).then(setVersion, () => setVersion(null));
  }, []);

  const showNotices = async () => {
    setLoading(true);
    // a separate chunk: the file is large and read only here
    setNotices((await import("../../../THIRD_PARTY_LICENSES.md?raw")).default);
    setLoading(false);
  };

  return (
    <div className="overlay" onClick={e => e.target === e.currentTarget && setAboutDialog(false)}>
      <div className="card pkg about">
        <h2>
          <img src={logo} alt="" width={28} height={28} /> Bunkai {version && <span className="dim">{version}</span>}
        </h2>
        <p>{t("about.tagline")}</p>
        <p>
          {t("about.license")}: <b>MIT OR Apache-2.0</b>
          <br />
          <span className="dim">{t("about.licenseNote")}</span>
        </p>
        <p>
          <a href={REPO} target="_blank" rel="noreferrer">
            {REPO}
          </a>
        </p>
        {notices === null ? (
          <button disabled={loading} onClick={showNotices}>
            {t("about.thirdParty")}
          </button>
        ) : (
          <>
            <h3>{t("about.thirdParty")}</h3>
            <pre className="notices">{notices}</pre>
          </>
        )}
        <div className="row2 end">
          <button onClick={() => setAboutDialog(false)}>{t("common.close")}</button>
        </div>
      </div>
    </div>
  );
}
