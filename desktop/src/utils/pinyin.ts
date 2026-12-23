const PINYIN_BOUNDARIES: ReadonlyArray<readonly [string, string]> = [
  ["a", "吖"],
  ["b", "八"],
  ["c", "嚓"],
  ["d", "咑"],
  ["e", "妸"],
  ["f", "发"],
  ["g", "旮"],
  ["h", "哈"],
  ["j", "几"],
  ["k", "咔"],
  ["l", "垃"],
  ["m", "呣"],
  ["n", "拏"],
  ["o", "喔"],
  ["p", "妑"],
  ["q", "七"],
  ["r", "呥"],
  ["s", "仨"],
  ["t", "他"],
  ["w", "屲"],
  ["x", "夕"],
  ["y", "丫"],
  ["z", "帀"],
];

const POLYPHONE_OVERRIDES: Record<string, string> = {
  阿: "a",
  重: "c",
  长: "c",
  行: "h",
  银: "y",
  微: "w",
  腾: "t",
  讯: "x",
  百: "b",
  度: "d",
  京: "j",
  东: "d",
  美: "m",
  团: "t",
  飞: "f",
  书: "s",
  钉: "d",
  淘: "t",
  宝: "b",
  支: "z",
  付: "f",
  网: "w",
  易: "y",
  云: "y",
  华: "h",
  为: "w",
  小: "x",
  米: "m",
  招: "z",
  商: "s",
  工: "g",
  建: "j",
  农: "n",
  邮: "y",
  政: "z",
  办: "b",
  公: "g",
  测: "c",
  试: "s",
  开: "k",
  发: "f",
  服: "f",
  务: "w",
  器: "q",
  财: "c",
  税: "s",
  证: "z",
  券: "q",
  基: "j",
  金: "j",
  企: "q",
  业: "y",
  个: "g",
  人: "r",
};

const zhCollator: Intl.Collator | null = (() => {
  if (typeof Intl === "undefined" || typeof Intl.Collator !== "function") {
    return null;
  }
  try {
    return new Intl.Collator("zh-Hans-CN", { sensitivity: "base" });
  } catch {
    return null;
  }
})();

const charInitialCache = new Map<string, string>();

export function clearPinyinCache(): void {
  charInitialCache.clear();
}

function isCjk(ch: string): boolean {
  const code = ch.codePointAt(0) ?? 0;
  return code >= 0x4e00 && code <= 0x9fff;
}

export function getCharPinyinInitial(ch: string): string {
  const cached = charInitialCache.get(ch);
  if (cached !== undefined) {
    return cached;
  }

  let resolved = "";
  const override = POLYPHONE_OVERRIDES[ch];
  if (override) {
    resolved = override;
  } else if (/^[a-z0-9]$/i.test(ch)) {
    resolved = ch.toLowerCase();
  } else if (isCjk(ch) && zhCollator) {
    if (zhCollator.compare(ch, PINYIN_BOUNDARIES[0][1]) >= 0) {
      let lo = 0;
      let hi = PINYIN_BOUNDARIES.length - 1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (zhCollator.compare(ch, PINYIN_BOUNDARIES[mid][1]) >= 0) {
          resolved = PINYIN_BOUNDARIES[mid][0];
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }
    }
  }

  charInitialCache.set(ch, resolved);
  return resolved;
}

export function extractPinyinInitials(text: string): string {
  let out = "";
  for (const ch of text ?? "") {
    out += getCharPinyinInitial(ch);
  }
  return out;
}

export interface EntrySearchIndex {
  combinedLower: string;
  issuerInitials: string;
  nameInitials: string;
  combinedInitials: string;
}

export function buildEntrySearchIndex(
  issuer: string,
  name: string
): EntrySearchIndex {
  const safeIssuer = issuer ?? "";
  const safeName = name ?? "";
  const issuerInitials = extractPinyinInitials(safeIssuer);
  const nameInitials = extractPinyinInitials(safeName);
  return {
    combinedLower: `${safeIssuer} ${safeName}`.toLowerCase(),
    issuerInitials,
    nameInitials,
    combinedInitials: `${issuerInitials}${nameInitials}`,
  };
}

export function matchesSearchIndex(
  index: EntrySearchIndex,
  query: string
): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) {
    return true;
  }
  if (index.combinedLower.includes(needle)) {
    return true;
  }

  const alphaNeedle = needle.replace(/[^a-z0-9]/g, "");
  if (!alphaNeedle) {
    return false;
  }

  return (
    index.issuerInitials.includes(alphaNeedle) ||
    index.nameInitials.includes(alphaNeedle) ||
    index.combinedInitials.includes(alphaNeedle)
  );
}
