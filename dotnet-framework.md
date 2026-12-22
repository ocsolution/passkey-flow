# Passkeys on .NET Framework (C#)

Adds passkeys to an ASP.NET Web API 2 server that **already has users and login**. The code does only the passkey work and calls your existing system through one small interface. It follows [server-flow.md](server-flow.md), so read that first.

## 1. Check your .NET version

| Your project targets | What to do |
| --- | --- |
| **4.7.2, 4.8, 4.8.1** | Use this guide. |
| **4.7, 4.7.1** | `Fido2.NetFramework` does not install: it needs 4.7.2. Install the 4.7.2 (or 4.8) Developer Pack, change **Project > Properties > Target framework**, and install the 4.7.2+ runtime on the server. It replaces 4.7 in place, so retest the other apps on that server. |
| **Cannot move to 4.7.2** | Put the passkey part in a small separate service on .NET 8, which your app calls. |
| **.NET 8 or later** | Use the original [`Fido2`](https://www.nuget.org/packages/Fido2) package. The flow is the same, but the method signatures differ from the code below. |

`Fido2.NetFramework` is a small community port of `Fido2`; its author describes it as a work in progress. Check that this is acceptable for your project.

## 2. Install packages

```powershell
Install-Package Fido2.NetFramework -Version 0.6.0
Install-Package System.IdentityModel.Tokens.Jwt -Version 7.1.2
Install-Package System.Text.Json -Version 8.0.5
Install-Package Microsoft.AspNet.WebApi -Version 5.3.0
Install-Package Microsoft.AspNet.WebApi.Cors -Version 5.3.0
```

Two of these fix gaps in `Fido2.NetFramework` 0.6.0:

- `System.IdentityModel.Tokens.Jwt`: the default would be 7.0.2, which has a known denial-of-service vulnerability (CVE-2024-21319).
- `System.Text.Json`: the library references version 7.0 but does not list it as a dependency, so you can get a `FileLoadException` without it.

Keep the binding redirects that NuGet adds to `Web.config`.

## 3. Configure

`Web.config`:

```xml
<appSettings>
  <add key="Passkey:RpName" value="My App" />
  <!-- Separate values with ";". Keep the main https domain first: passkeys are bound to it forever. -->
  <add key="Passkey:Origins" value="https://app.example.com" />
  <!-- The next three are only for mobile apps -->
  <add key="Passkey:AndroidPackages" value="net.ocsolution.passkey" />
  <!-- SHA-256 of each Android signing key: AB:CD:... -->
  <add key="Passkey:AndroidFingerprints" value="" />
  <!-- TEAMID.bundle.id of each iOS app -->
  <add key="Passkey:AppleAppIds" value="" />
</appSettings>

<system.webServer>
  <modules>
    <!-- WebDAV blocks DELETE requests -->
    <remove name="WebDAVModule" />
  </modules>
  <handlers>
    <remove name="WebDAV" />
    <remove name="ExtensionlessUrlHandler-Integrated-4.0" />
    <remove name="OPTIONSVerbHandler" />
    <add name="ExtensionlessUrlHandler-Integrated-4.0" path="*." verb="*"
         type="System.Web.Handlers.TransferRequestHandler"
         preCondition="integratedMode,runtimeVersionv4.0" />
    <!-- Without this, IIS looks for a real .json file and returns 404 -->
    <add name="AssetLinks" path=".well-known/assetlinks.json" verb="GET"
         type="System.Web.Handlers.TransferRequestHandler"
         preCondition="integratedMode,runtimeVersionv4.0" />
  </handlers>
</system.webServer>
```

## 4. Add the code

C# 7.3. Rename the namespace if you like.

| File | Role |
| --- | --- |
| `PasskeyAccounts.cs` | **The connection to your system. You write this part.** |
| `PasskeySettings.cs` | Settings, RP ID choice, allowed origins |
| `PasskeyModels.cs` | Stored records and JSON bodies |
| `PasskeyStore.cs` | Storage interface, plus an in-memory version for the first run |
| `PasskeyService.cs` | The passkey flows |
| `PasskeyControllers.cs` | HTTP routes and error format |
| `WebApiConfig.cs` | Startup |

### PasskeyAccounts.cs

```csharp
// file: PasskeyAccounts.cs
using System.Net.Http;

namespace PasskeyServer
{
    /// <summary>The few things the passkey code needs to know about your user.</summary>
    public class PasskeyUser
    {
        public string Id;              // your user ID, as text
        public string Username;        // shown in the passkey picker
        public string DisplayName;
        public byte[] WebAuthnUserId;  // the user handle: new column, null until first used
    }

    /// <summary>Implement this with your existing user and login code.</summary>
    public interface IPasskeyAccounts
    {
        /// <summary>The signed-in user from your session or token, or null.</summary>
        PasskeyUser CurrentUser(HttpRequestMessage request);

        PasskeyUser FindById(string userId);
        PasskeyUser FindByUsername(string username);

        /// <summary>Save the handle only if the user has none yet, and return the stored one.</summary>
        byte[] SaveUserHandle(string userId, byte[] handle);

        /// <summary>
        /// The passkey is verified. Check that the user is not disabled or locked (if so,
        /// throw new ApiException(403, "...")), then create your normal session or token.
        /// The returned object is sent to the app as JSON.
        /// </summary>
        object SignIn(PasskeyUser user, HttpRequestMessage request);
    }
}
```

An outline of your implementation. `_users` and `_login` stand for your own classes:

```csharp
public class MyAccounts : IPasskeyAccounts
{
    public PasskeyUser CurrentUser(HttpRequestMessage request)
    {
        // Works with any login that sets the current principal (OWIN, Forms, JWT).
        var identity = request.GetRequestContext().Principal?.Identity;
        return identity?.IsAuthenticated == true ? FindByUsername(identity.Name) : null;
    }

    public PasskeyUser FindById(string userId) => Map(_users.GetById(int.Parse(userId)));
    public PasskeyUser FindByUsername(string username) => Map(_users.GetByName(username));

    public byte[] SaveUserHandle(string userId, byte[] handle)
    {
        // UPDATE Users SET WebAuthnUserId = @handle WHERE Id = @id AND WebAuthnUserId IS NULL;
        // SELECT WebAuthnUserId FROM Users WHERE Id = @id;
        return _users.SaveUserHandle(int.Parse(userId), handle);
    }

    public object SignIn(PasskeyUser user, HttpRequestMessage request)
    {
        var account = _users.GetById(int.Parse(user.Id));
        if (!account.IsActive) throw new ApiException(403, "This account is disabled");
        return _login.CreateSession(account);  // the same call your password login makes
    }

    // Map returns null when the user is null.
}
```

If your API uses **cookies**, protect the `POST` and `DELETE` passkey routes against CSRF the same way as your other routes.

### PasskeySettings.cs

```csharp
// file: PasskeySettings.cs
using System;
using System.Collections.Generic;
using System.Configuration;
using System.Linq;
using Microsoft.IdentityModel.Tokens;

namespace PasskeyServer
{
    public class PasskeySettings
    {
        public string RpName = "Passkey Demo";
        public string[] Origins = { "http://localhost:3000" };
        public string[] AndroidPackages = { };
        public string[] AndroidFingerprints = { };
        public string[] AppleAppIds = { };

        public TimeSpan ChallengeLifetime = TimeSpan.FromMinutes(5);

        public static PasskeySettings FromAppSettings()
        {
            string Get(string key) => ConfigurationManager.AppSettings["Passkey:" + key] ?? "";
            string[] List(string key) => Get(key)
                .Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(v => v.Trim()).Where(v => v != "").ToArray();

            return new PasskeySettings
            {
                RpName = Get("RpName"),
                Origins = List("Origins"),
                AndroidPackages = List("AndroidPackages"),
                AndroidFingerprints = List("AndroidFingerprints"),
                AppleAppIds = List("AppleAppIds"),
            };
        }

        /// <summary>
        /// The RP ID is the host of the request's Origin, when that origin is listed.
        /// Anything else gets the host of the first https origin.
        /// </summary>
        public string RpIdFor(string origin)
        {
            var match = Origins.Contains(origin)
                ? origin
                : Origins.FirstOrDefault(o => o.StartsWith("https://")) ?? Origins[0];
            return new Uri(match).Host;
        }

        /// <summary>
        /// Web origins, plus "android:apk-key-hash:..." for each Android signing key.
        /// iOS apps send "https://domain", so they need nothing extra.
        /// </summary>
        public HashSet<string> AllowedOrigins()
        {
            var android = AndroidFingerprints.Select(f =>
            {
                var bytes = f.Split(':').Select(h => Convert.ToByte(h, 16)).ToArray();
                if (bytes.Length != 32)
                    throw new ConfigurationErrorsException("Not a SHA-256 fingerprint: " + f);
                return "android:apk-key-hash:" + Base64UrlEncoder.Encode(bytes);
            });
            return new HashSet<string>(Origins.Concat(android));
        }
    }
}
```

### PasskeyModels.cs

```csharp
// file: PasskeyModels.cs
using System;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace PasskeyServer
{
    // --- Stored records ---

    public class CredentialRecord
    {
        public string Id;              // base64url, case-sensitive
        public string UserId;
        public byte[] PublicKey;       // COSE format, exactly as the library returns it
        public long SignCount;
        public string Transports;      // "internal,hybrid"
        public string DeviceType;      // "single_device" | "multi_device"
        public bool BackedUp;
        public string Name;
        public DateTime CreatedAt;
        public DateTime? LastUsedAt;
    }

    public class ChallengeRecord
    {
        public string Id;
        public string Kind;            // "registration" | "authentication"
        public string OptionsJson;     // holds the challenge and the RP ID
        public DateTime ExpiresAt;
        public string UserId;          // who is adding a passkey; null for sign-in
    }

    // --- Request bodies ---

    public class LoginOptionsIn
    {
        [JsonProperty("username")] public string Username { get; set; }
    }

    public class VerifyIn
    {
        [JsonProperty("challenge_id")] public string ChallengeId { get; set; }
        [JsonProperty("credential")] public JObject Credential { get; set; }
        [JsonProperty("passkey_name")] public string PasskeyName { get; set; }
    }

    // --- Response bodies ---

    public class OptionsOut
    {
        [JsonProperty("challenge_id")] public string ChallengeId { get; set; }
        [JsonProperty("options")] public JObject Options { get; set; }
    }

    public class PasskeyOut
    {
        public PasskeyOut(CredentialRecord c)
        {
            Id = c.Id; Name = c.Name; DeviceType = c.DeviceType; BackedUp = c.BackedUp;
            CreatedAt = c.CreatedAt; LastUsedAt = c.LastUsedAt;
        }
        [JsonProperty("id")] public string Id { get; }
        [JsonProperty("name")] public string Name { get; }
        [JsonProperty("device_type")] public string DeviceType { get; }
        [JsonProperty("backed_up")] public bool BackedUp { get; }
        [JsonProperty("created_at")] public DateTime CreatedAt { get; }
        [JsonProperty("last_used_at")] public DateTime? LastUsedAt { get; }
    }

    /// <summary>Becomes an HTTP error with the body {"detail": "..."}.</summary>
    public class ApiException : Exception
    {
        public int Status { get; }
        public ApiException(int status, string detail) : base(detail) { Status = status; }
    }
}
```

### PasskeyStore.cs

`InMemoryPasskeyStore` loses everything on restart. Use it to get the flow working, then replace it with your database ([section 6](#6-use-sql-server)).

```csharp
// file: PasskeyStore.cs
using System;
using System.Collections.Generic;
using System.Linq;

namespace PasskeyServer
{
    public interface IPasskeyStore
    {
        CredentialRecord FindCredential(string id);
        List<CredentialRecord> ListCredentials(string userId);
        /// <summary>Returns false if the passkey ID is already registered.</summary>
        bool AddCredential(CredentialRecord credential);
        void UpdateCredentialAfterLogin(CredentialRecord credential);
        void DeleteCredential(string id);

        void SaveChallenge(ChallengeRecord challenge);
        /// <summary>Read AND delete in one atomic step. Returns null if it is not there.</summary>
        ChallengeRecord TakeChallenge(string id);
    }

    public class InMemoryPasskeyStore : IPasskeyStore
    {
        private readonly object _lock = new object();
        private readonly Dictionary<string, CredentialRecord> _credentials = new Dictionary<string, CredentialRecord>();
        private readonly Dictionary<string, ChallengeRecord> _challenges = new Dictionary<string, ChallengeRecord>();

        public CredentialRecord FindCredential(string id)
        {
            lock (_lock) return id != null && _credentials.TryGetValue(id, out var c) ? c : null;
        }

        public List<CredentialRecord> ListCredentials(string userId)
        {
            lock (_lock)
                return _credentials.Values.Where(c => c.UserId == userId).OrderBy(c => c.CreatedAt).ToList();
        }

        public bool AddCredential(CredentialRecord credential)
        {
            lock (_lock)
            {
                if (_credentials.ContainsKey(credential.Id)) return false;
                _credentials[credential.Id] = credential;
                return true;
            }
        }

        public void UpdateCredentialAfterLogin(CredentialRecord credential)
        {
            lock (_lock) _credentials[credential.Id] = credential;
        }

        public void DeleteCredential(string id) { lock (_lock) _credentials.Remove(id); }

        public void SaveChallenge(ChallengeRecord challenge)
        {
            lock (_lock)
            {
                var expired = _challenges.Values.Where(c => c.ExpiresAt < DateTime.UtcNow).Select(c => c.Id).ToList();
                foreach (var id in expired) _challenges.Remove(id);
                _challenges[challenge.Id] = challenge;
            }
        }

        public ChallengeRecord TakeChallenge(string id)
        {
            lock (_lock)
            {
                if (id == null || !_challenges.TryGetValue(id, out var c)) return null;
                _challenges.Remove(id);
                return c;
            }
        }
    }
}
```

### PasskeyService.cs

```csharp
// file: PasskeyService.cs
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json.Linq;

namespace PasskeyServer
{
    public class PasskeyService
    {
        private const string Registration = "registration";
        private const string Authentication = "authentication";

        private readonly PasskeySettings _settings;
        private readonly IPasskeyStore _store;
        private readonly IPasskeyAccounts _accounts;
        private readonly HashSet<string> _origins;

        public PasskeyService(PasskeySettings settings, IPasskeyStore store, IPasskeyAccounts accounts)
        {
            _settings = settings;
            _store = store;
            _accounts = accounts;
            _origins = settings.AllowedOrigins();
        }

        // ---------------------------------------------------------------
        // Flow 1: add a passkey (user is signed in)
        // ---------------------------------------------------------------

        public OptionsOut AddPasskeyOptions(PasskeyUser user, string origin)
        {
            var options = Fido(_settings.RpIdFor(origin)).RequestNewCredential(
                new Fido2User
                {
                    Id = user.WebAuthnUserId ?? _accounts.SaveUserHandle(user.Id, RandomBytes(32)),
                    Name = user.Username,
                    DisplayName = string.IsNullOrEmpty(user.DisplayName) ? user.Username : user.DisplayName,
                },
                Descriptors(_store.ListCredentials(user.Id)),
                new AuthenticatorSelection
                {
                    ResidentKey = ResidentKeyRequirement.Required,
                    UserVerification = UserVerificationRequirement.Required,
                },
                AttestationConveyancePreference.None);
            options.PubKeyCredParams = new List<PubKeyCredParam>
            {
                PubKeyCredParam.Ed25519, PubKeyCredParam.ES256, PubKeyCredParam.RS256,
            };
            return Save(new ChallengeRecord { Kind = Registration, UserId = user.Id }, options.ToJson());
        }

        public async Task<PasskeyOut> AddPasskeyVerify(PasskeyUser user, VerifyIn body)
        {
            var challenge = TakeChallenge(body, Registration);
            if (challenge.UserId != user.Id) throw UnknownChallenge();
            var credential = await VerifyRegistration(challenge, body, user);
            if (!_store.AddCredential(credential))
                throw new ApiException(400, "This passkey is already registered");
            return new PasskeyOut(credential);
        }

        // ---------------------------------------------------------------
        // Flow 2: sign in with a passkey
        // ---------------------------------------------------------------

        public OptionsOut LoginOptions(LoginOptionsIn body, string origin)
        {
            var allowed = new List<CredentialRecord>();
            if (!string.IsNullOrEmpty(body?.Username))
            {
                var user = _accounts.FindByUsername(body.Username);
                if (user != null) allowed = _store.ListCredentials(user.Id);
            }
            var options = Fido(_settings.RpIdFor(origin))
                .GetAssertionOptions(Descriptors(allowed), UserVerificationRequirement.Required);
            return Save(new ChallengeRecord { Kind = Authentication }, options.ToJson());
        }

        /// <summary>Returns the verified user. The controller then calls your SignIn.</summary>
        public async Task<PasskeyUser> LoginVerify(VerifyIn body)
        {
            var challenge = TakeChallenge(body, Authentication);
            var response = Parse<AuthenticatorAssertionRawResponse>(body.Credential);
            if (response.Id == null || response.RawId == null || response.Response == null
                || !response.Id.SequenceEqual(response.RawId))
                throw new ApiException(400, "Malformed credential");

            var credential = _store.FindCredential(Base64UrlEncoder.Encode(response.RawId));
            if (credential == null) throw new ApiException(400, "Unknown passkey");
            var user = _accounts.FindById(credential.UserId);
            if (user?.WebAuthnUserId == null) throw new ApiException(400, "Passkey does not belong to this account");

            var options = AssertionOptions.FromJson(challenge.OptionsJson);
            VerifyAssertionResult result;
            try
            {
                result = await Fido(options.RpId).MakeAssertionAsync(
                    response, options, credential.PublicKey, new List<byte[]>(), (uint)credential.SignCount,
                    (args, _) => Task.FromResult(args.UserHandle.SequenceEqual(user.WebAuthnUserId)));
            }
            catch (Exception e)  // the library also throws other types on malformed input
            {
                throw new ApiException(400, "Authentication failed: " + e.Message);
            }
            // The library accepts a counter that goes back to 0. The WebAuthn spec does not.
            if (credential.SignCount > 0 && result.SignCount == 0)
                throw new ApiException(400, "Authentication failed: sign count went backwards");

            credential.SignCount = result.SignCount;
            credential.BackedUp = result.IsBackedUp;
            credential.LastUsedAt = DateTime.UtcNow;
            _store.UpdateCredentialAfterLogin(credential);
            return user;
        }

        // ---------------------------------------------------------------
        // Flow 3: list and delete (user is signed in)
        // ---------------------------------------------------------------

        public List<PasskeyOut> ListPasskeys(PasskeyUser user)
        {
            return _store.ListCredentials(user.Id).Select(c => new PasskeyOut(c)).ToList();
        }

        public void DeletePasskey(PasskeyUser user, string id)
        {
            var credential = _store.FindCredential(id);
            if (credential == null || credential.UserId != user.Id)
                throw new ApiException(404, "Passkey not found");
            // If a user can have no other way to sign in, refuse to delete the last passkey here.
            _store.DeleteCredential(id);
        }

        // ---------------------------------------------------------------
        // Shared steps
        // ---------------------------------------------------------------

        private Fido2 Fido(string rpId)
        {
            return new Fido2(new Fido2Configuration
            {
                ServerDomain = rpId,
                ServerName = _settings.RpName,
                Origins = _origins,
                Timeout = (uint)_settings.ChallengeLifetime.TotalMilliseconds,
                ChallengeSize = 64,
            });
        }

        private OptionsOut Save(ChallengeRecord challenge, string optionsJson)
        {
            challenge.Id = Guid.NewGuid().ToString();
            challenge.OptionsJson = optionsJson;
            challenge.ExpiresAt = DateTime.UtcNow + _settings.ChallengeLifetime;
            _store.SaveChallenge(challenge);

            // The library adds "status" and "errorMessage", and writes unset values as
            // null. Browsers reject some nulls (e.g. "transports": null), so drop them.
            var json = JObject.Parse(optionsJson);
            json.Remove("status");
            json.Remove("errorMessage");
            foreach (var p in json.Descendants().OfType<JProperty>()
                         .Where(p => p.Value.Type == JTokenType.Null).ToList())
                p.Remove();
            return new OptionsOut { ChallengeId = challenge.Id, Options = json };
        }

        private ChallengeRecord TakeChallenge(VerifyIn body, string kind)
        {
            if (body?.ChallengeId == null || body.Credential == null)
                throw new ApiException(422, "challenge_id and credential are required");
            if (body.PasskeyName?.Length > 64)
                throw new ApiException(422, "passkey_name is too long");
            // Taken before verification: a challenge is used up even if verification fails.
            var challenge = _store.TakeChallenge(body.ChallengeId);
            if (challenge == null || challenge.Kind != kind) throw UnknownChallenge();
            if (challenge.ExpiresAt < DateTime.UtcNow) throw new ApiException(400, "Challenge expired");
            return challenge;
        }

        private async Task<CredentialRecord> VerifyRegistration(ChallengeRecord challenge, VerifyIn body, PasskeyUser user)
        {
            var response = Parse<AuthenticatorAttestationRawResponse>(body.Credential);
            var options = CredentialCreateOptions.FromJson(challenge.OptionsJson);
            RegisteredPublicKeyCredential result;
            try
            {
                // The "is this ID new?" callback always says yes: the store checks it
                // with a unique key on insert, which is also safe for parallel requests.
                result = (await Fido(options.Rp.Id).MakeNewCredentialAsync(
                    response, options, (args, _) => Task.FromResult(true))).Result;
            }
            catch (Exception e)  // the library also throws other types on malformed input
            {
                throw new ApiException(400, "Registration failed: " + e.Message);
            }

            // The library does not return the transports, so read them from the request.
            var transports = (body.Credential["response"]?["transports"] as JArray ?? new JArray())
                .Where(t => t.Type == JTokenType.String).Select(t => (string)t);
            return new CredentialRecord
            {
                Id = Base64UrlEncoder.Encode(result.Id),
                UserId = user.Id,
                PublicKey = result.PublicKey,
                SignCount = result.SignCount,
                Transports = string.Join(",", transports),
                DeviceType = result.IsBackupEligible ? "multi_device" : "single_device",
                BackedUp = result.IsBackedUp,
                Name = string.IsNullOrEmpty(body.PasskeyName) ? "Passkey" : body.PasskeyName,
                CreatedAt = DateTime.UtcNow,
            };
        }

        private static T Parse<T>(JObject credential)
        {
            try { return credential.ToObject<T>(); }
            catch (Exception e) { throw new ApiException(400, "Malformed credential: " + e.Message); }
        }

        private static List<PublicKeyCredentialDescriptor> Descriptors(IEnumerable<CredentialRecord> credentials)
        {
            return credentials.Select(c =>
            {
                var transports = new List<AuthenticatorTransport>();
                foreach (var name in (c.Transports ?? "").Split(','))
                {
                    // Skip values this library version does not know.
                    if (Enum.TryParse(name.Replace("-", ""), true, out AuthenticatorTransport t)) transports.Add(t);
                }
                return new PublicKeyCredentialDescriptor(
                    PublicKeyCredentialType.PublicKey, Base64UrlEncoder.DecodeBytes(c.Id),
                    transports.Count > 0 ? transports.ToArray() : null);
            }).ToList();
        }

        private static byte[] RandomBytes(int length)
        {
            var bytes = new byte[length];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
            return bytes;
        }

        private static ApiException UnknownChallenge() => new ApiException(400, "Unknown or already used challenge");
    }
}
```

### PasskeyControllers.cs

```csharp
// file: PasskeyControllers.cs
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using System.Web.Http;
using System.Web.Http.Filters;

namespace PasskeyServer
{
    /// <summary>Errors as {"detail": "..."}.</summary>
    public class ApiExceptionFilterAttribute : ExceptionFilterAttribute
    {
        public override void OnException(HttpActionExecutedContext context)
        {
            if (!(context.Exception is ApiException e)) return;
            context.Response = context.Request.CreateResponse((HttpStatusCode)e.Status, new { detail = e.Message });
        }
    }

    [RoutePrefix("auth")]
    [ApiExceptionFilter]
    public class PasskeyController : ApiController
    {
        private static PasskeyService Service => WebApiConfig.Passkeys;

        private string Origin =>
            Request.Headers.TryGetValues("Origin", out var values) ? values.FirstOrDefault() : null;

        private PasskeyUser CurrentUser() =>
            WebApiConfig.Accounts.CurrentUser(Request) ?? throw new ApiException(401, "Not authenticated");

        // Flow 1: add a passkey

        [HttpPost, Route("passkeys/options")]
        public OptionsOut AddPasskeyOptions() => Service.AddPasskeyOptions(CurrentUser(), Origin);

        [HttpPost, Route("passkeys/verify")]
        public Task<PasskeyOut> AddPasskeyVerify(VerifyIn body) => Service.AddPasskeyVerify(CurrentUser(), body);

        // Flow 2: sign in with a passkey

        [HttpPost, Route("login/options")]
        public OptionsOut LoginOptions(LoginOptionsIn body) => Service.LoginOptions(body, Origin);

        [HttpPost, Route("login/verify")]
        public async Task<object> LoginVerify(VerifyIn body)
        {
            var user = await Service.LoginVerify(body);
            return WebApiConfig.Accounts.SignIn(user, Request);
        }

        // Flow 3: list and delete

        [HttpGet, Route("passkeys")]
        public List<PasskeyOut> ListPasskeys() => Service.ListPasskeys(CurrentUser());

        [HttpDelete, Route("passkeys/{id}")]
        public void DeletePasskey(string id) => Service.DeletePasskey(CurrentUser(), id);
    }

    /// <summary>Files that connect the mobile apps to this domain.</summary>
    [RoutePrefix(".well-known")]
    public class WellKnownController : ApiController
    {
        [HttpGet, Route("assetlinks.json")]
        public object AssetLinks() => WebApiConfig.Settings.AndroidPackages.Select(package => new
        {
            relation = new[]
            {
                "delegate_permission/common.handle_all_urls",
                "delegate_permission/common.get_login_creds",
            },
            target = new
            {
                @namespace = "android_app",
                package_name = package,
                sha256_cert_fingerprints = WebApiConfig.Settings.AndroidFingerprints,
            },
        }).ToList();

        [HttpGet, Route("apple-app-site-association")]
        public object AppleAppSiteAssociation() =>
            new { webcredentials = new { apps = WebApiConfig.Settings.AppleAppIds } };
    }
}
```

If your API requires sign-in everywhere (a global `[Authorize]` filter), add `[AllowAnonymous]` to `LoginOptions`, `LoginVerify` and `WellKnownController`.

### WebApiConfig.cs

Merge this with your own `App_Start/WebApiConfig.cs`. The formatter lines affect your whole API, so skip any that would change your existing responses.

```csharp
// file: WebApiConfig.cs
using System.Web.Http;
using System.Web.Http.Cors;
using Newtonsoft.Json;

namespace PasskeyServer
{
    public static class WebApiConfig
    {
        public static PasskeySettings Settings { get; private set; }
        public static IPasskeyAccounts Accounts { get; private set; }
        public static PasskeyService Passkeys { get; private set; }

        // Global.asax.cs, Application_Start:
        //   GlobalConfiguration.Configure(c =>
        //       WebApiConfig.Register(c, PasskeySettings.FromAppSettings(),
        //           new InMemoryPasskeyStore(), new MyAccounts()));
        public static void Register(HttpConfiguration config, PasskeySettings settings,
            IPasskeyStore store, IPasskeyAccounts accounts)
        {
            Settings = settings;
            Accounts = accounts;
            Passkeys = new PasskeyService(settings, store, accounts);

            // Only needed when the web app is on a different origin than this API. If your login
            // uses cookies, also set SupportsCredentials = true. Skip this if you already set up CORS.
            config.EnableCors(new EnableCorsAttribute(string.Join(",", settings.Origins), "*", "*"));

            // JSON only, and dates in UTC with a "Z".
            config.Formatters.Remove(config.Formatters.XmlFormatter);
            config.Formatters.JsonFormatter.SerializerSettings.DateTimeZoneHandling = DateTimeZoneHandling.Utc;

            config.MapHttpAttributeRoutes();
        }
    }
}
```

## 5. Check the library with a real passkey

Run this once before connecting any app. It verifies a passkey made on a real Android phone, saved in [`doc/create/`](../create/) and [`doc/login/`](../login/), and needs no network, database or phone. If it throws, the problem is in the packages or binding redirects, not in your flow.

```csharp
// file: PasskeySelfCheck.cs
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Fido2NetLib;
using Newtonsoft.Json;

namespace PasskeyServer
{
    public static class PasskeySelfCheck
    {
        /// <param name="docFolder">Path of this repository's "doc" folder.</param>
        public static async Task Run(string docFolder)
        {
            string Load(string file) => File.ReadAllText(Path.Combine(docFolder, file));

            var fido = new Fido2(new Fido2Configuration
            {
                // Do not change: the saved sample was signed for this domain.
                ServerDomain = "passkey.sovanlabs.com",
                ServerName = "Self check",
                Origins = new HashSet<string>
                {
                    "android:apk-key-hash:Tm9nyHPcg0jSDk1WbIHXhHq9f23gq4ES7dBVMXHnePk",
                },
            });

            var createOptions = CredentialCreateOptions.FromJson(Load("create/options-mobile.json"));
            var created = (await fido.MakeNewCredentialAsync(
                JsonConvert.DeserializeObject<AuthenticatorAttestationRawResponse>(Load("create/credential-mobile.json")),
                createOptions, (args, _) => Task.FromResult(true))).Result;

            await fido.MakeAssertionAsync(
                JsonConvert.DeserializeObject<AuthenticatorAssertionRawResponse>(Load("login/credential-mobile.json")),
                AssertionOptions.FromJson(Load("login/options-mobile.json")),
                created.PublicKey, new List<byte[]>(), created.SignCount,
                (args, _) => Task.FromResult(args.UserHandle.SequenceEqual(createOptions.User.Id)));
        }
    }
}
```

## 6. Use SQL Server

Implement `IPasskeyStore` with your usual data access (ADO.NET, Dapper, Entity Framework). Tables:

```sql
-- Your user table: replace "Users", and VARCHAR(36) below, with your table and ID type
ALTER TABLE Users ADD WebAuthnUserId VARBINARY(64) NULL;
GO
CREATE UNIQUE INDEX UX_Users_WebAuthnUserId ON Users(WebAuthnUserId)
    WHERE WebAuthnUserId IS NOT NULL;

CREATE TABLE PasskeyCredential (
    -- base64url is case-sensitive, so a binary collation is REQUIRED here
    Id          VARCHAR(1364) COLLATE Latin1_General_BIN2 NOT NULL PRIMARY KEY NONCLUSTERED,
    UserId      VARCHAR(36)    NOT NULL REFERENCES Users(Id),
    PublicKey   VARBINARY(MAX) NOT NULL,
    SignCount   BIGINT         NOT NULL,
    Transports  VARCHAR(200)   NOT NULL,
    DeviceType  VARCHAR(20)    NOT NULL,
    BackedUp    BIT            NOT NULL,
    Name        NVARCHAR(64)   NOT NULL,
    CreatedAt   DATETIME2      NOT NULL,
    LastUsedAt  DATETIME2      NULL
);
CREATE INDEX IX_PasskeyCredential_UserId ON PasskeyCredential(UserId);

CREATE TABLE PasskeyChallenge (
    Id           VARCHAR(36)   NOT NULL PRIMARY KEY,
    Kind         VARCHAR(20)   NOT NULL,
    OptionsJson  NVARCHAR(MAX) NOT NULL,
    ExpiresAt    DATETIME2     NOT NULL,
    UserId       VARCHAR(36)   NULL
);
```

Points that matter:

- **`TakeChallenge` must be one statement.** A `SELECT` followed by a `DELETE` lets two parallel requests use the same challenge.

  ```sql
  DELETE FROM PasskeyChallenge OUTPUT DELETED.* WHERE Id = @Id;
  ```

- **`AddCredential`**: do not check first and insert after. Insert, and return `false` on a duplicate-key error (`SqlException.Number` 2601 or 2627).
- **Dates** come back from `DATETIME2` with `Kind = Unspecified`. Apply `DateTime.SpecifyKind(value, DateTimeKind.Utc)`, or the JSON times can be wrong.
- `SaveChallenge` should also run `DELETE FROM PasskeyChallenge WHERE ExpiresAt < SYSUTCDATETIME()`.

## 7. Go live

1. Host the API over HTTPS on the passkey domain, or proxy `/auth/*` and `/.well-known/*` to it.
2. Test on the web first: sign in the usual way, add a passkey, sign out, sign in with the passkey.
3. For mobile, open `https://<domain>/.well-known/assetlinks.json` in a browser first, then test the app.
4. Go through the [test checklist](server-flow.md#test-your-server).

To use the `web/` and `mobile/` apps from this repository, see [what they expect](server-flow.md#using-this-repositorys-apps).

## What was tested

The C# files on this page (except the `MyAccounts` outline) compile for .NET Framework 4.7.2. Their endpoints pass HTTP tests with a software passkey, including wrong origin, reused challenge, changed signature, old sign count, wrong user and disabled user. The self-check in section 5 also passes. Those tests ran on the .NET 8 runtime on macOS, so **not** tested yet: a real .NET Framework runtime, IIS and the `Web.config` above, and the SQL Server scripts.

## Common problems

| Symptom | Cause |
| --- | --- |
| Package will not install, "not compatible with .NETFramework,Version=v4.7" | Target framework is below 4.7.2 ([section 1](#1-check-your-net-version)). |
| `FileLoadException` for `System.Text.Json`, `Newtonsoft.Json`, `System.Memory`, `Microsoft.IdentityModel.*` | Missing binding redirects. Run `Add-BindingRedirect` in the Package Manager Console. |
| Browser: "transports ... cannot be converted to a sequence" | `null` values were sent in `options`. Return the cleaned JSON, as `Save` does. |
| "Fully qualified origin ... not equal to" on Android | The signing key's fingerprint is missing. Debug, upload and Play App Signing keys are all different. |
| "Unknown passkey" for a passkey that exists | Credential ID was changed or cut when stored, or belongs to another database. |
| "Unknown or already used challenge" on every request | Several servers or IIS worker processes with `InMemoryPasskeyStore`. Use the database. |
| 401 on `/auth/login/options` | A global `[Authorize]` filter. Add `[AllowAnonymous]`. |
| 404 on `assetlinks.json`, 405 on `DELETE` | IIS handlers ([section 3](#3-configure)). |
