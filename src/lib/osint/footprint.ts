/**
 * Vector 3: Cross-Platform Username & Git Commit Email Footprint (Anti-False-Positive Hardened)
 *
 * Anti-False-Positive Protections:
 * 1. GitHub Commit Authorship Filter: Ignores merged/rebased third-party contributor commits inside
 *    PushEvents — only attributes a commit email when GitHub links the commit `author.login === handle`
 *    OR commit `author.name` / `author.email` matches the user's verified GitHub profile / email.
 * 2. npm Exact Maintainer Match: Rejects fuzzy `maintainer:` search hits where the handle is only a
 *    substring (e.g., `alex` matching `alexander`), and ONLY inspects the matching maintainer's own email,
 *    never a co-maintainer's publisher email.
 * 3. Short-Handle Collision Guard: Generic handles (<= 6 pure letters like `andi`, `alex`, `dev`) on
 *    Reddit/HN/GitLab are tagged `unverified-handle-collision` unless bio/name/domain/email corroborates
 *    ownership, preventing false cross-person correlation.
 */
import type { RawFindingInput } from "@/types/zerotrace";
import { checkGravatarHash } from "./breach";

function githubHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "ZeroTrace-T3N-Confidential-OSINT/1.0",
  };
  const token = process.env.GITHUB_TOKEN?.trim();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function isHighEntropyHandle(handle: string): boolean {
  if (handle.length >= 8) return true;
  // Contains digits, underscore, hyphen, or dot -> much higher specificity than a 4-letter first name
  if (/[0-9_.-]/.test(handle) && handle.length >= 5) return true;
  return false;
}

function textCorroboratesSubject(
  text: string,
  context: { fullName?: string; email?: string; domain?: string }
): boolean {
  const lower = text.toLowerCase();
  if (context.fullName && context.fullName.trim().length >= 4) {
    if (lower.includes(context.fullName.trim().toLowerCase())) return true;
  }
  if (context.email && context.email.includes("@")) {
    const mail = context.email.trim().toLowerCase();
    const mailLocal = mail.split("@")[0];
    const mailDom = mail.split("@")[1];
    if (lower.includes(mail)) return true;
    if (
      mailDom &&
      !["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com"].includes(mailDom) &&
      lower.includes(mailDom)
    ) {
      return true;
    }
    if (mailLocal && mailLocal.length >= 6 && lower.includes(mailLocal)) return true;
  }
  if (context.domain && context.domain.trim().length >= 4) {
    if (lower.includes(context.domain.trim().toLowerCase())) return true;
  }
  return false;
}

const AUTOMATED_COMMIT_EMAILS = [
  "noreply.github.com",
  "dependabot",
  "github-actions",
  "renovate",
  "snyk-bot",
  "greenkeeper",
  "codecov",
];

function isValidPersonalOrWorkCommitEmail(email: string): boolean {
  const lower = email.trim().toLowerCase();
  if (!lower.includes("@") || lower.endsWith(".local") || lower.includes("(none)")) return false;
  return !AUTOMATED_COMMIT_EMAILS.some((bot) => lower.includes(bot));
}

export async function scanCrossPlatformFootprint(params: {
  username?: string;
  email?: string;
  fullName?: string;
  domain?: string;
}): Promise<{
  executed: boolean;
  platformsChecked: string[];
  profilesMatched: number;
  gitEmailsExposed: number;
  findings: RawFindingInput[];
}> {
  const handle = params.username?.trim().replace(/^@/, "");
  const cleanEmail = params.email?.trim().toLowerCase();
  const subjectCtx = {
    fullName: params.fullName,
    email: cleanEmail,
    domain: params.domain,
  };

  if (!handle && !cleanEmail) {
    return {
      executed: false,
      platformsChecked: [],
      profilesMatched: 0,
      gitEmailsExposed: 0,
      findings: [],
    };
  }

  const findings: RawFindingInput[] = [];
  const platformsChecked: string[] = [];
  let profilesMatched = 0;
  let gitEmailsExposed = 0;

  const tasks: Array<Promise<void>> = [];

  if (handle && /^[A-Za-z0-9_.-]{2,39}$/.test(handle)) {
    const highEntropy = isHighEntropyHandle(handle);
    const handleLower = handle.toLowerCase();

    // 1. GitHub Profile + Strictly-Attributed Commit Email Leak Detection
    platformsChecked.push("GitHub");
    tasks.push(
      (async () => {
        const userRes = await fetch(`https://api.github.com/users/${encodeURIComponent(handle)}`, {
          headers: githubHeaders(),
          signal: AbortSignal.timeout(7500),
        });
        if (!userRes.ok) return;

        const user = (await userRes.json()) as {
          login: string;
          type?: string;
          html_url: string;
          name?: string | null;
          company?: string | null;
          blog?: string | null;
          location?: string | null;
          email?: string | null;
          bio?: string | null;
          public_repos?: number;
          created_at?: string;
        };

        // Ignore GitHub Organization accounts when auditing an individual handle unless corroborated
        if (user.type === "Organization" && !textCorroboratesSubject(`${user.name} ${user.blog} ${user.email}`, subjectCtx)) {
          return;
        }

        const profileBlob = `${user.name || ""} ${user.company || ""} ${user.blog || ""} ${user.email || ""} ${user.bio || ""}`;
        const corroborated = highEntropy || textCorroboratesSubject(profileBlob, subjectCtx);

        profilesMatched += 1;
        const metaParts = [
          user.name ? `Name: ${user.name}` : null,
          user.company ? `Org: ${user.company}` : null,
          user.location ? `Location: ${user.location}` : null,
          user.email ? `Public Profile Email: ${user.email}` : null,
          user.blog ? `Website: ${user.blog}` : null,
        ].filter(Boolean);

        findings.push({
          id: `fp-github-profile-${handle}`,
          vector: "username_footprint",
          badge: "WEB",
          title: corroborated
            ? `GitHub Developer Profile (@${user.login})`
            : `GitHub Handle Match (@${user.login}) [Unverified Collision]`,
          source_url: user.html_url,
          snippet:
            metaParts.length > 0
              ? `Public GitHub identity @${user.login}: ${metaParts.join(" | ")}. Public repos: ${user.public_repos ?? 0}.`
              : `Active GitHub account @${user.login} (${user.public_repos ?? 0} public repositories).`,
          source_label: corroborated ? "GitHub REST API" : "GitHub REST API · Generic Handle",
          published_date: user.created_at?.slice(0, 10) || null,
          metadata_tags: [
            "github",
            corroborated ? "corroborated-match" : "unverified-handle-collision",
          ],
        });

        // Strictly verify commit authorship via `/repos/{owner}/{repo}/commits?author={user.login}`
        // so merged third-party commits in PushEvents NEVER falsely attribute someone else's email!
        const discoveredEmails = new Map<string, { url: string; repo: string }>();

        if ((user.public_repos ?? 0) > 0) {
          const reposRes = await fetch(
            `https://api.github.com/users/${encodeURIComponent(user.login)}/repos?type=owner&sort=pushed&per_page=4`,
            {
              headers: githubHeaders(),
              signal: AbortSignal.timeout(6500),
            }
          );
          if (reposRes.ok) {
            const repos = (await reposRes.json()) as Array<{
              full_name?: string;
              fork?: boolean;
            }>;
            const ownedRepos = repos.filter((r) => !r.fork && r.full_name).slice(0, 2);

            for (const repo of ownedRepos) {
              const commitsRes = await fetch(
                `https://api.github.com/repos/${repo.full_name}/commits?author=${encodeURIComponent(user.login)}&per_page=4`,
                {
                  headers: githubHeaders(),
                  signal: AbortSignal.timeout(6500),
                }
              );
              if (!commitsRes.ok) continue;
              const commits = (await commitsRes.json()) as Array<{
                html_url?: string;
                author?: { login?: string } | null;
                commit?: { author?: { name?: string; email?: string } };
              }>;

              for (const cm of commits) {
                // Anti-False-Positive: require GitHub's verified `cm.author.login` to equal `user.login`!
                if (cm.author?.login?.toLowerCase() !== user.login.toLowerCase()) continue;
                const mail = cm.commit?.author?.email?.trim().toLowerCase();
                if (mail && isValidPersonalOrWorkCommitEmail(mail) && !discoveredEmails.has(mail)) {
                  discoveredEmails.set(mail, {
                    repo: repo.full_name!,
                    url: cm.html_url || `https://github.com/${repo.full_name}`,
                  });
                }
              }
            }
          }
        }

        // Secondary fallback on PushEvents ONLY if commit author name exactly matches user's GitHub name or login
        if (discoveredEmails.size === 0) {
          const eventsRes = await fetch(
            `https://api.github.com/users/${encodeURIComponent(user.login)}/events/public?per_page=15`,
            {
              headers: githubHeaders(),
              signal: AbortSignal.timeout(6500),
            }
          );
          if (eventsRes.ok) {
            const events = (await eventsRes.json()) as Array<{
              type?: string;
              repo?: { name?: string };
              payload?: {
                commits?: Array<{
                  sha?: string;
                  author?: { name?: string; email?: string };
                }>;
              };
            }>;
            const expectedNameLower = user.name?.trim().toLowerCase();

            for (const ev of events) {
              if (ev.type !== "PushEvent" || !ev.payload?.commits) continue;
              for (const c of ev.payload.commits) {
                const authorName = c.author?.name?.trim().toLowerCase();
                const mail = c.author?.email?.trim().toLowerCase();
                const isSelfAuthored =
                  authorName === handleLower ||
                  (expectedNameLower && authorName === expectedNameLower) ||
                  (cleanEmail && mail === cleanEmail);

                if (
                  isSelfAuthored &&
                  mail &&
                  isValidPersonalOrWorkCommitEmail(mail) &&
                  !discoveredEmails.has(mail)
                ) {
                  const repoName = ev.repo?.name || `${user.login}/repo`;
                  discoveredEmails.set(mail, {
                    repo: repoName,
                    url: c.sha
                      ? `https://github.com/${repoName}/commit/${c.sha}`
                      : `https://github.com/${repoName}`,
                  });
                }
              }
            }
          }
        }

        let idx = 0;
        for (const [leakedEmail, info] of discoveredEmails.entries()) {
          gitEmailsExposed += 1;
          findings.push({
            id: `fp-git-email-${idx++}`,
            vector: "git_commit_email",
            badge: "COMMIT",
            title: `Git Commit Header Exposes Author Email (${info.repo})`,
            source_url: info.url,
            snippet: `Verified commit authored by @${user.login} in ${info.repo} exposes raw email <${leakedEmail}> — creating a direct deanonymization / doxxing bridge.`,
            source_label: "GitHub Verified Commit Author API",
            published_date: null,
            metadata_tags: ["git-commit-leak", "corroborated-match", info.repo],
          });
        }
      })().catch(() => {})
    );

    // 2. GitLab Public API (exact username match enforced)
    platformsChecked.push("GitLab");
    tasks.push(
      (async () => {
        const res = await fetch(
          `https://gitlab.com/api/v4/users?username=${encodeURIComponent(handle)}`,
          { signal: AbortSignal.timeout(6500) }
        );
        if (!res.ok) return;
        const users = (await res.json()) as Array<{
          username: string;
          name?: string;
          web_url: string;
          state?: string;
        }>;
        const match = users.find(
          (u) => u.username?.toLowerCase() === handleLower && u.state !== "blocked"
        );
        if (!match) return;
        const corroborated =
          highEntropy || textCorroboratesSubject(match.name || "", subjectCtx);
        profilesMatched += 1;
        findings.push({
          id: `fp-gitlab-${handle}`,
          vector: "username_footprint",
          badge: "WEB",
          title: corroborated
            ? `GitLab Account Correlation (@${match.username})`
            : `GitLab Handle Match (@${match.username}) [Unverified Collision]`,
          source_url: match.web_url,
          snippet: `GitLab account @${match.username}${match.name ? ` (Display Name: ${match.name})` : ""} active on gitlab.com.`,
          source_label: "GitLab v4 API",
          published_date: null,
          metadata_tags: [
            "gitlab",
            corroborated ? "corroborated-match" : "unverified-handle-collision",
          ],
        });
      })().catch(() => {})
    );

    // 3. HackerNews Firebase Official API
    platformsChecked.push("HackerNews");
    tasks.push(
      (async () => {
        const res = await fetch(
          `https://hacker-news.firebaseio.com/v0/user/${encodeURIComponent(handle)}.json`,
          { signal: AbortSignal.timeout(6500) }
        );
        if (!res.ok) return;
        const hn = (await res.json()) as {
          id?: string;
          karma?: number;
          about?: string;
          created?: number;
        } | null;
        if (!hn?.id || hn.id.toLowerCase() !== handleLower) return;
        const cleanAbout = hn.about ? hn.about.replace(/<[^>]+>/g, " ").slice(0, 180) : "";
        const corroborated = highEntropy || textCorroboratesSubject(cleanAbout, subjectCtx);
        profilesMatched += 1;
        findings.push({
          id: `fp-hn-${handle}`,
          vector: "username_footprint",
          badge: "WEB",
          title: corroborated
            ? `Hacker News Profile (${hn.id}, ${hn.karma ?? 0} karma)`
            : `Hacker News Handle (${hn.id}) [Unverified Collision]`,
          source_url: `https://news.ycombinator.com/user?id=${encodeURIComponent(hn.id)}`,
          snippet: cleanAbout
            ? `Hacker News bio on @${hn.id}: "${cleanAbout}"`
            : `Public Hacker News account @${hn.id} (${hn.karma ?? 0} karma).`,
          source_label: "Hacker News API",
          published_date: hn.created
            ? new Date(hn.created * 1000).toISOString().slice(0, 10)
            : null,
          metadata_tags: [
            "hackernews",
            corroborated ? "corroborated-match" : "unverified-handle-collision",
          ],
        });
      })().catch(() => {})
    );

    // 4. Reddit Public About JSON (filters suspended/deleted accounts)
    platformsChecked.push("Reddit");
    tasks.push(
      (async () => {
        const res = await fetch(
          `https://www.reddit.com/user/${encodeURIComponent(handle)}/about.json`,
          {
            headers: {
              "User-Agent": "ZeroTraceConfidentialOSINT/1.0 (by /u/zerotrace_t3)",
              Accept: "application/json",
            },
            signal: AbortSignal.timeout(6500),
          }
        );
        if (!res.ok) return;
        const json = (await res.json()) as {
          data?: {
            name?: string;
            is_suspended?: boolean;
            total_karma?: number;
            created_utc?: number;
            subreddit?: { public_description?: string; title?: string };
          };
        };
        if (
          !json.data?.name ||
          json.data.is_suspended ||
          json.data.name.toLowerCase() !== handleLower
        ) {
          return;
        }
        const desc = json.data.subreddit?.public_description?.trim() || "";
        const corroborated =
          highEntropy ||
          textCorroboratesSubject(`${desc} ${json.data.subreddit?.title || ""}`, subjectCtx);
        profilesMatched += 1;
        findings.push({
          id: `fp-reddit-${handle}`,
          vector: "username_footprint",
          badge: "WEB",
          title: corroborated
            ? `Reddit Account Correlation (u/${json.data.name})`
            : `Reddit Handle Match (u/${json.data.name}) [Unverified Collision]`,
          source_url: `https://www.reddit.com/user/${encodeURIComponent(json.data.name)}`,
          snippet: `Active Reddit identity u/${json.data.name} (${json.data.total_karma ?? 0} karma)${desc ? `. Bio: "${desc.slice(0, 140)}"` : "."}`,
          source_label: "Reddit Public API",
          published_date: json.data.created_utc
            ? new Date(json.data.created_utc * 1000).toISOString().slice(0, 10)
            : null,
          metadata_tags: [
            "reddit",
            corroborated ? "corroborated-match" : "unverified-handle-collision",
          ],
        });
      })().catch(() => {})
    );

    // 5. npm Registry Maintainer Metadata — STRICT exact maintainer username match!
    platformsChecked.push("npm");
    tasks.push(
      (async () => {
        const res = await fetch(
          `https://registry.npmjs.org/-/v1/search?text=maintainer:${encodeURIComponent(handle)}&size=8`,
          { signal: AbortSignal.timeout(6500) }
        );
        if (!res.ok) return;
        const data = (await res.json()) as {
          objects?: Array<{
            package?: {
              name?: string;
              links?: { npm?: string };
              publisher?: { username?: string; email?: string };
              maintainers?: Array<{ username?: string; email?: string }>;
            };
          }>;
        };

        // Find a package where `maintainers[]` or `publisher` has an EXACT case-insensitive username match!
        let matchedPkgName: string | null = null;
        let matchedPkgUrl: string | null = null;
        let exactMaintainerEmail: string | undefined;

        for (const obj of data.objects || []) {
          const pkg = obj.package;
          if (!pkg?.name) continue;
          const exactMaint = (pkg.maintainers || []).find(
            (m) => m.username?.toLowerCase() === handleLower
          );
          const isExactPublisher = pkg.publisher?.username?.toLowerCase() === handleLower;

          if (exactMaint || isExactPublisher) {
            matchedPkgName = pkg.name;
            matchedPkgUrl =
              pkg.links?.npm || `https://www.npmjs.com/~${encodeURIComponent(handle)}`;
            exactMaintainerEmail = isExactPublisher
              ? pkg.publisher?.email
              : exactMaint?.email;
            break;
          }
        }

        if (!matchedPkgName) return;

        const corroborated =
          highEntropy ||
          (exactMaintainerEmail
            ? textCorroboratesSubject(exactMaintainerEmail, subjectCtx)
            : false);

        profilesMatched += 1;
        if (exactMaintainerEmail && corroborated) {
          gitEmailsExposed += 1;
        }

        findings.push({
          id: `fp-npm-${handle}`,
          vector: exactMaintainerEmail && corroborated ? "git_commit_email" : "username_footprint",
          badge: exactMaintainerEmail ? "COMMIT" : "WEB",
          title: corroborated
            ? `npm Package Maintainer Footprint (${matchedPkgName})`
            : `npm Maintainer Handle (@${handle} on ${matchedPkgName}) [Verify Homonym]`,
          source_url: matchedPkgUrl!,
          snippet: exactMaintainerEmail
            ? `Public npm registry metadata for package "${matchedPkgName}" exposes maintainer email <${exactMaintainerEmail}> on npm handle @${handle}.`
            : `Exact npm maintainer @${handle} publishes package "${matchedPkgName}".`,
          source_label: "npm Registry API",
          published_date: null,
          metadata_tags: [
            "npm",
            corroborated ? "corroborated-match" : "unverified-handle-collision",
          ],
        });
      })().catch(() => {})
    );

    // 6. Keybase Cryptographic Identity Graph Lookup (cryptographically signed proofs!)
    platformsChecked.push("Keybase");
    tasks.push(
      (async () => {
        const res = await fetch(
          `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${encodeURIComponent(handle)}`,
          { signal: AbortSignal.timeout(6500) }
        );
        if (!res.ok) return;
        const kb = (await res.json()) as {
          them?: Array<{
            basics?: { username?: string };
            profile?: { full_name?: string; bio?: string; location?: string };
            proofs_summary?: {
              all?: Array<{ proof_type?: string; nametag?: string }>;
            };
          } | null>;
        };
        const entry = kb.them?.[0];
        if (!entry?.basics?.username || entry.basics.username.toLowerCase() !== handleLower) {
          return;
        }
        const proofs = (entry.proofs_summary?.all || [])
          .map((p) => `${p.proof_type}:${p.nametag}`)
          .slice(0, 6)
          .join(", ");
        const corroborated =
          highEntropy ||
          textCorroboratesSubject(
            `${entry.profile?.full_name || ""} ${entry.profile?.bio || ""} ${proofs}`,
            subjectCtx
          );
        profilesMatched += 1;
        findings.push({
          id: `fp-keybase-${handle}`,
          vector: "username_footprint",
          badge: "WEB",
          title: `Keybase Cross-Signed Identity Graph (@${entry.basics.username})`,
          source_url: `https://keybase.io/${encodeURIComponent(entry.basics.username)}`,
          snippet: `Keybase profile links @${entry.basics.username}${entry.profile?.full_name ? ` (${entry.profile.full_name})` : ""}${proofs ? ` to cryptographic proofs: ${proofs}` : ""}.`,
          source_label: "Keybase Lookup API",
          published_date: null,
          metadata_tags: [
            "keybase",
            corroborated ? "corroborated-match" : "unverified-handle-collision",
          ],
        });
      })().catch(() => {})
    );
  }

  // 7. Gravatar MD5 Hash Correlation for Email (exact 128-bit hash of verified email -> 0% homonym collision)
  if (cleanEmail) {
    platformsChecked.push("Gravatar");
    tasks.push(
      (async () => {
        const md5 = checkGravatarHash(cleanEmail);
        const res = await fetch(`https://www.gravatar.com/avatar/${md5}?d=404`, {
          method: "HEAD",
          signal: AbortSignal.timeout(5500),
        });
        if (res.status === 200) {
          profilesMatched += 1;
          findings.push({
            id: "fp-gravatar-hash",
            vector: "username_footprint",
            badge: "WEB",
            title: `Public Gravatar Hash Active (MD5 ${md5.slice(0, 10)}…)`,
            source_url: `https://www.gravatar.com/${md5}`,
            snippet: `Email ${cleanEmail} resolves to an active public Gravatar profile/avatar hash (${md5.slice(0, 12)}…), enabling reverse-image correlation across public sites.`,
            source_label: "Gravatar Hash Probe",
            published_date: null,
            metadata_tags: ["gravatar", "corroborated-match"],
          });
        }
      })().catch(() => {})
    );
  }

  await Promise.allSettled(tasks);

  return {
    executed: true,
    platformsChecked,
    profilesMatched,
    gitEmailsExposed,
    findings,
  };
}
