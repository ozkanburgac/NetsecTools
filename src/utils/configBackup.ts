export interface NetSecConfigBackup {
  schema: 'netsec-tool-config';
  version: 1;
  exportedAt: string;
  uiLayout: {
    theme: 'dark' | 'light';
    tabOrder: string[];
    coreToolsOrder: string[];
  };
  tabs: {
    enabledTabIds: string[];
  };
  widgets: {
    enabledWidgetIds: string[];
    widgetOrder: string[];
  };
}

export interface ConfigValidationCatalog {
  validTabIds: string[];
  validCoreToolIds: string[];
  validWidgetIds: string[];
}

export type ParseConfigBackupResult =
  | {
      ok: true;
      config: NetSecConfigBackup;
      warnings: string[];
    }
  | {
      ok: false;
      error: string;
    };

function sanitizeUniqueIdList(
  input: unknown,
  validIds: string[],
  fieldLabel: string,
  warnings: string[]
): string[] {
  if (!Array.isArray(input)) {
    throw new Error(`Invalid or missing "${fieldLabel}" array in configuration file.`);
  }

  const validSet = new Set(validIds);
  const seen = new Set<string>();
  const cleaned: string[] = [];
  let ignoredCount = 0;

  for (const item of input) {
    if (typeof item !== 'string') {
      ignoredCount += 1;
      continue;
    }
    if (!validSet.has(item)) {
      ignoredCount += 1;
      continue;
    }
    if (!seen.has(item)) {
      seen.add(item);
      cleaned.push(item);
    }
  }

  if (ignoredCount > 0) {
    warnings.push(`Ignored ${ignoredCount} unknown or invalid entry(ies) in ${fieldLabel}.`);
  }

  return cleaned;
}

function completeOrderList(cleaned: string[], validIds: string[]): string[] {
  const existing = new Set(cleaned);
  const missing = validIds.filter((id) => !existing.has(id));
  return [...cleaned, ...missing];
}

export function buildConfigBackup(params: {
  theme: 'dark' | 'light';
  tabOrder: string[];
  coreToolsOrder: string[];
  enabledTabIds: string[];
  enabledWidgetIds: string[];
  widgetOrder: string[];
}): NetSecConfigBackup {
  return {
    schema: 'netsec-tool-config',
    version: 1,
    exportedAt: new Date().toISOString(),
    uiLayout: {
      theme: params.theme,
      tabOrder: [...params.tabOrder],
      coreToolsOrder: [...params.coreToolsOrder],
    },
    tabs: {
      enabledTabIds: [...params.enabledTabIds],
    },
    widgets: {
      enabledWidgetIds: [...params.enabledWidgetIds],
      widgetOrder: [...params.widgetOrder],
    },
  };
}

export function parseAndValidateConfigBackup(
  rawText: string,
  catalog: ConfigValidationCatalog
): ParseConfigBackupResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return {
      ok: false,
      error: 'The selected file is not valid JSON. Please choose a valid configuration backup file.',
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      error: 'Configuration file must contain a JSON object.',
    };
  }

  const data = parsed as Record<string, unknown>;

  if (data.schema !== 'netsec-tool-config') {
    return {
      ok: false,
      error: 'Unrecognized configuration format (expected schema "netsec-tool-config").',
    };
  }

  if (data.version !== 1) {
    return {
      ok: false,
      error: `Unsupported configuration backup version (${String(data.version)}).`,
    };
  }

  const uiLayout = data.uiLayout as Record<string, unknown> | undefined;
  const tabsSection = data.tabs as Record<string, unknown> | undefined;
  const widgetsSection = data.widgets as Record<string, unknown> | undefined;

  if (!uiLayout || typeof uiLayout !== 'object') {
    return { ok: false, error: 'Missing "uiLayout" section in configuration file.' };
  }
  if (!tabsSection || typeof tabsSection !== 'object') {
    return { ok: false, error: 'Missing "tabs" section in configuration file.' };
  }
  if (!widgetsSection || typeof widgetsSection !== 'object') {
    return { ok: false, error: 'Missing "widgets" section in configuration file.' };
  }

  const theme = uiLayout.theme;
  if (theme !== 'dark' && theme !== 'light') {
    return { ok: false, error: 'Invalid "uiLayout.theme" value (expected "dark" or "light").' };
  }

  const warnings: string[] = [];

  try {
    const cleanedTabOrder = sanitizeUniqueIdList(
      uiLayout.tabOrder,
      catalog.validTabIds,
      'uiLayout.tabOrder',
      warnings
    );
    const cleanedCoreToolsOrder = sanitizeUniqueIdList(
      uiLayout.coreToolsOrder,
      catalog.validCoreToolIds,
      'uiLayout.coreToolsOrder',
      warnings
    );
    const cleanedEnabledTabIds = sanitizeUniqueIdList(
      tabsSection.enabledTabIds,
      catalog.validTabIds,
      'tabs.enabledTabIds',
      warnings
    );
    const cleanedEnabledWidgetIds = sanitizeUniqueIdList(
      widgetsSection.enabledWidgetIds,
      catalog.validWidgetIds,
      'widgets.enabledWidgetIds',
      warnings
    );
    const cleanedWidgetOrder = sanitizeUniqueIdList(
      widgetsSection.widgetOrder,
      catalog.validWidgetIds,
      'widgets.widgetOrder',
      warnings
    );

    // Ensure essential navigation views remain accessible after restore
    const essentialTabs = ['dashboard', 'settings'].filter((id) =>
      catalog.validTabIds.includes(id)
    );
    for (const essentialId of essentialTabs) {
      if (!cleanedEnabledTabIds.includes(essentialId)) {
        cleanedEnabledTabIds.push(essentialId);
      }
    }

    const normalizedConfig: NetSecConfigBackup = {
      schema: 'netsec-tool-config',
      version: 1,
      exportedAt:
        typeof data.exportedAt === 'string' && data.exportedAt.trim()
          ? data.exportedAt
          : new Date().toISOString(),
      uiLayout: {
        theme,
        tabOrder: completeOrderList(cleanedTabOrder, catalog.validTabIds),
        coreToolsOrder: completeOrderList(cleanedCoreToolsOrder, catalog.validCoreToolIds),
      },
      tabs: {
        enabledTabIds: cleanedEnabledTabIds,
      },
      widgets: {
        enabledWidgetIds: cleanedEnabledWidgetIds,
        widgetOrder: completeOrderList(cleanedWidgetOrder, catalog.validWidgetIds),
      },
    };

    return { ok: true, config: normalizedConfig, warnings };
  } catch (err: any) {
    return {
      ok: false,
      error: err?.message || 'Configuration file failed schema validation.',
    };
  }
}

export function downloadConfigBackup(config: NetSecConfigBackup): string {
  const dateStamp = new Date().toISOString().slice(0, 10);
  const filename = `netsec-config-backup-${dateStamp}.json`;
  const blob = new Blob([JSON.stringify(config, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return filename;
}
