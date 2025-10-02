import { generatePKCE } from "@openauthjs/openauth/pkce"
import { randomBytes, randomUUID } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
const AUTHORIZE_URL = "https://auth.openai.com/oauth/authorize"
const TOKEN_URL = "https://auth.openai.com/oauth/token"
const REDIRECT_URI = "http://localhost:1455/auth/callback"
const SCOPE = "openid profile email offline_access"
const BASE_URL = "https://chatgpt.com/backend-api/codex"
const ORIGINATOR = "codex_cli_rs"

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)

const PROMPT_PATH = resolve(__dirname, "prompt.md")
const GPT5_PROMPT_PATH = resolve(__dirname, "gpt_5_codex_prompt.md")

let DEFAULT_INSTRUCTIONS = "You are a coding agent running in the Codex CLI."
try {
  DEFAULT_INSTRUCTIONS = readFileSync(PROMPT_PATH, "utf8")
} catch {}

let GPT5_INSTRUCTIONS = DEFAULT_INSTRUCTIONS
try {
  GPT5_INSTRUCTIONS = readFileSync(GPT5_PROMPT_PATH, "utf8")
} catch {}

function getDefaultInstructionsForModel(model) {
  if (typeof model === "string" && (model.startsWith("gpt-5") || model.indexOf("codex", 0) >= 0)) {
    return GPT5_INSTRUCTIONS
  }
  return DEFAULT_INSTRUCTIONS
}

function createState() {
  return randomBytes(32).toString("base64url")
}

function parseAuthorizationInput(input) {
  const value = input.trim()
  if (!value) return {}

  try {
    const url = new URL(value)
    return {
      code: url.searchParams.get("code") ?? undefined,
      state: url.searchParams.get("state") ?? undefined,
    }
  } catch {}

  const stripped = value.startsWith("http://") || value.startsWith("https://") ? value : `${REDIRECT_URI}?${value}`
  try {
    const url = new URL(stripped)
    return {
      code: url.searchParams.get("code") ?? undefined,
      state: url.searchParams.get("state") ?? undefined,
    }
  } catch {}

  if (value.includes("#")) {
    const [code, state] = value.split("#", 2)
    return { code, state }
  }

  if (value.includes("code=")) {
    const params = new URLSearchParams(value)
    return {
      code: params.get("code") ?? undefined,
      state: params.get("state") ?? undefined,
    }
  }

  return { code: value }
}

function parseJwtClaims(token) {
  if (!token) return undefined
  const parts = token.split(".")
  if (parts.length < 2) return undefined
  try {
    return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"))
  } catch {
    return undefined
  }
}

function extractAccountIdFromClaims(claims) {
  if (!claims || typeof claims !== "object") return undefined
  const authClaims = claims?.["https://api.openai.com/auth"]
  return (
    authClaims?.chatgpt_account_id ??
    authClaims?.account_id ??
    claims?.["https://chatgpt.com/account_id"] ??
    claims?.account_id ??
    claims?.sub
  )
}

function extractAccountId({ idToken, accessToken }) {
  return (
    extractAccountIdFromClaims(parseJwtClaims(idToken)) ??
    extractAccountIdFromClaims(parseJwtClaims(accessToken))
  )
}

function tryParseJson(value) {
  if (typeof value !== "string") return undefined
  try {
    return JSON.parse(value)
  } catch {
    return undefined
  }
}

async function exchangeAuthorizationCode(code, verifier) {
  const params = new URLSearchParams()
  params.set("grant_type", "authorization_code")
  params.set("code", code)
  params.set("redirect_uri", REDIRECT_URI)
  params.set("client_id", CLIENT_ID)
  params.set("code_verifier", verifier)

  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: params,
  })

  if (!response.ok) {
    return { type: "failed" }
  }

  const json = await response.json()
  if (!json.id_token || !json.refresh_token || !json.access_token || typeof json.expires_in !== "number") {
    return { type: "failed" }
  }

  return {
    type: "success",
    idToken: json.id_token,
    refresh: json.refresh_token,
    access: json.access_token,
    expires: Date.now() + json.expires_in * 1000,
    accountId: extractAccountId({ idToken: json.id_token, accessToken: json.access_token }),
    conversationId: randomUUID(),
  }
}

async function refreshAccessToken(refreshToken) {
  if (!refreshToken) return undefined
  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: CLIENT_ID,
      scope: "openid profile email",
    }),
  })

  if (!response.ok) {
    return undefined
  }

  const json = await response.json()
  if (!json.id_token || !json.access_token || typeof json.expires_in !== "number") {
    return undefined
  }

  return {
    access: json.access_token,
    refresh: json.refresh_token ?? refreshToken,
    expires: Date.now() + json.expires_in * 1000,
    idToken: json.id_token,
    accountId: extractAccountId({ idToken: json.id_token, accessToken: json.access_token }),
  }
}

/**
 * @type {import('@opencode-ai/plugin').Plugin}
 */
export async function OpenAIAuthPlugin({ client }) {
  return {
    auth: {
      provider: "openai",
      async loader(getAuth, provider) {
        const auth = await getAuth()
        if (auth?.type !== "oauth") return {}

        let access = auth.access
        let refresh = auth.refresh
        let expires = auth.expires
        let idToken = auth.idToken
        let accountId = auth.accountId ?? extractAccountId({ idToken, accessToken: access })
        let conversationId = auth.conversationId ?? randomUUID()

        if (!auth.conversationId) {
          await client.auth.set({
            path: { id: "openai" },
            body: {
              ...auth,
              conversationId,
            },
          })
        }
        return {
          apiKey: "",
          baseURL: BASE_URL,
          /**
           * @param {RequestInfo} input
           * @param {RequestInit} [init]
           */
          async fetch(input, init) {
            const current = await getAuth()
            if (!current || current.type !== "oauth") return fetch(input, init)

            access = current.access
            refresh = current.refresh
            expires = current.expires
            idToken = current.idToken ?? idToken
            accountId =
              current.accountId ?? accountId ?? extractAccountId({ idToken, accessToken: access })
            conversationId = current.conversationId ?? conversationId ?? randomUUID()

            if (!access || typeof expires !== "number" || expires - Date.now() < 30_000) {
              const refreshed = await refreshAccessToken(refresh)
              if (!refreshed) return fetch(input, init)
              access = refreshed.access
              refresh = refreshed.refresh
              expires = refreshed.expires
              idToken = refreshed.idToken ?? idToken
              accountId = refreshed.accountId ?? accountId
              await client.auth.set({
                path: { id: "openai" },
                body: {
                  type: "oauth",
                  refresh,
                  access,
                  expires,
                  idToken,
                  accountId,
                  conversationId,
                },
              })
            }

            const headers = new Headers(init?.headers ?? {})
            headers.delete("x-api-key")
            headers.set("authorization", `Bearer ${access}`)
            if (accountId) headers.set("chatgpt-account-id", accountId)
            headers.set("OpenAI-Beta", "responses=experimental")
            headers.set("originator", ORIGINATOR)
            headers.set("conversation_id", conversationId)
            headers.set("session_id", conversationId)

            const nextInit = { ...init, headers }
            const contentType = headers.get("content-type")?.toLowerCase()

            if (typeof nextInit.body === "string") {
              const parsed = tryParseJson(nextInit.body)
              if (parsed && typeof parsed === "object") {
                if (Array.isArray(parsed.input)) {
                  parsed.input = parsed.input.filter((item) => {
                    if (!item || typeof item !== "object") return true
                    return item.role !== "system"
                  })
                }
                if (parsed.store === undefined) parsed.store = false
                if (parsed.store === false && Array.isArray(parsed.input)) {
                  for (const item of parsed.input) {
                    if (item && typeof item === "object" && "id" in item) {
                      delete item.id
                    }
                  }
                }
                if (process.env.CODEX_DEBUG_PLUGIN) {
                  try {
                    writeFileSync(
                      resolve(__dirname, "last-request.json"),
                      JSON.stringify(parsed, null, 2),
                    )
                  } catch {}
                }
                if (!parsed.prompt_cache_key && conversationId)
                  parsed.prompt_cache_key = conversationId
                if (parsed.stream !== true) parsed.stream = true
                parsed.instructions = getDefaultInstructionsForModel(parsed.model)
                if ("max_output_tokens" in parsed) {
                  delete parsed.max_output_tokens
                }
                if (parsed.text && typeof parsed.text === "object" && "max_output_tokens" in parsed.text) {
                  delete parsed.text.max_output_tokens
                  if (Object.keys(parsed.text).length === 0) {
                    delete parsed.text
                  }
                }
                nextInit.body = JSON.stringify(parsed)
                if (!contentType || !contentType.includes("application/json")) {
                  headers.set("content-type", "application/json")
                }
              }
            }

             const response = await fetch(input, {
               ...nextInit,
             })

             // Handle rate limit errors
             if (response.status === 429) {
               const errorText = await response.text()
               try {
                 const errorJson = JSON.parse(errorText)
                 if (errorJson.error && errorJson.error.message) {
                   // Extract retry information if available
                   const message = errorJson.error.message
                   if (message.includes('usage limit') || message.includes('rate limit')) {
                     // Create a more detailed error message with retry information
                     const error = new Error(message)
                     error.retryAfter = errorJson.retry_after || null
                     throw error
                   }
                 }
               } catch (e) {
                 // If parsing fails, just throw the raw error
                 const error = new Error(`Rate limit exceeded: ${errorText}`)
                 error.retryAfter = null
                 throw error
               }
             }

             return response
          },
        }
      },
      methods: [
        {
          label: "ChatGPT OAuth (Codex backend)",
          type: "oauth",
          authorize: async () => {
            const pkce = await generatePKCE()
            const state = createState()
            const url = new URL(AUTHORIZE_URL)
            url.searchParams.set("response_type", "code")
            url.searchParams.set("client_id", CLIENT_ID)
            url.searchParams.set("redirect_uri", REDIRECT_URI)
            url.searchParams.set("scope", SCOPE)
            url.searchParams.set("code_challenge", pkce.challenge)
            url.searchParams.set("code_challenge_method", "S256")
            url.searchParams.set("state", state)
            url.searchParams.set("id_token_add_organizations", "true")
            url.searchParams.set("codex_cli_simplified_flow", "true")
            url.searchParams.set("originator", ORIGINATOR)

            return {
              url: url.toString(),
              instructions:
                "After completing the ChatGPT authorization, copy the full callback URL (http://localhost:1455/auth/callback?code=...&state=...) and paste it here:",
              method: "code",
              callback: async (input) => {
                const { code, state: returnedState } = parseAuthorizationInput(input)
                if (!code || returnedState !== state) {
                  return { type: "failed" }
                }
                return exchangeAuthorizationCode(code, pkce.verifier)
              },
            }
          },
        },
        {
          provider: "openai",
          label: "Manually enter API Key",
          type: "api",
        },
      ],
    },
  }
}
