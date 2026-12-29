# Secure Vault

Secure Vault is a feature in the Harden System Security app that lets you create portable encrypted vaults anywhere you choose in order to store secrets and safely access them whenever you want. Use **Tokens** to store TOTP (Time-based One-Time Password) secrets and generate two-factor authentication codes. Use **Silos** to store files and folders in portable encrypted containers.

## Vault Cryptographic Architecture

Secure Vault uses authenticated encryption, strong password-based key derivation, and a layered key hierarchy to protect vault contents.

The vault uses **AES-256-GCM (Advanced Encryption Standard with a 256-bit key in Galois/Counter Mode)** for encryption and authentication. AES-GCM protects both confidentiality and integrity, which means encrypted vault data cannot be read or modified without detection. The implementation uses a **96-bit AES-GCM nonce** and a **128-bit AES-GCM authentication tag**.

The vault password is not used directly to encrypt TOTP secrets. Instead, the password is processed with **PBKDF2-HMAC-SHA3-512 (Password-Based Key Derivation Function 2 using Hash-based Message Authentication Code with Secure Hash Algorithm 3 with a 512-bit digest)** using **1,000,000 iterations** and a **256-bit random salt**. This produces password-derived key material used to protect the vault's internal key material.

Secure Vault generates a random **256-bit vault data key** for the vault. This vault data key is protected using **AES-256-GCM** with key material derived from the user's password. The encrypted vault data key is stored in the vault file alongside the password KDF (Key Derivation Function) parameters required to unlock it.

Token records are encrypted with a separate record encryption key derived from the vault data key using **HKDF-SHA3-512 (HMAC-based Key Derivation Function using SHA3-512)**. This creates a clear cryptographic hierarchy:

1. The user password derives password-based key material.
2. The password-derived key material unlocks the vault data key.
3. The vault data key derives the record encryption key.
4. The record encryption key protects the encrypted TOTP records.

Each TOTP record is encrypted independently with **AES-256-GCM**. A record contains the token metadata, TOTP algorithm, digit count, period, secret bytes, notes, and the date the token was added to the vault. Each encrypted record has its own AES-GCM nonce, authentication tag, and ciphertext, so records are protected as separate authenticated payloads inside the same vault.

Secure Vault uses **AAD (Additional Authenticated Data)** with AES-GCM to bind encrypted data to vault-specific metadata. AAD is authenticated but not encrypted. This means vault context can become part of the authentication boundary without becoming part of the ciphertext itself. If that authenticated context changes, AES-GCM verification fails and the encrypted data is rejected.

The AAD is built from structured vault context and hashed with **SHA3-512** before being supplied to AES-GCM. Separate AAD domains are used for vault key wrapping and token record encryption, keeping each cryptographic operation scoped to its intended purpose and preventing encrypted components from being replayed or interpreted in the wrong cryptographic context.

The vault is stored as a JSON envelope and uses the following cryptographic parameters:

| Component | Algorithm or value |
| --- | --- |
| Vault encryption | **AES-256-GCM** |
| Password key derivation | **PBKDF2-HMAC-SHA3-512** |
| Password KDF iterations | **1,000,000** |
| Password KDF salt size | **256-bit** |
| Vault data key size | **256-bit** |
| Record key derivation | **HKDF-SHA3-512** |
| AES-GCM AAD hashing | **SHA3-512** |
| AES-GCM nonce size | **96-bit** |
| AES-GCM authentication tag size | **128-bit** |
| Vault format version | **1** |

For TOTP generation, Secure Vault supports the standard HMAC-based algorithms:

| TOTP algorithm | Hash function |
| --- | --- |
| SHA1 (Secure Hash Algorithm 1) | **HMAC-SHA1** |
| SHA256 (Secure Hash Algorithm 2 with a 256-bit digest) | **HMAC-SHA256** |
| SHA512 (Secure Hash Algorithm 2 with a 512-bit digest) | **HMAC-SHA512** |

Supported TOTP code lengths are **6**, **7**, and **8** digits. The default manual-entry profile is **HMAC-SHA1**, **6 digits**, and a **30-second** period.

## Runtime Memory Protection

Secure Vault does not leave its most sensitive runtime material exposed in ordinary plaintext memory while the vault is unlocked. After the vault is opened, the vault data key and stored TOTP secret material are placed under an additional in-memory protection layer using Windows protected memory.

This protection uses **CryptProtectMemory** with **CRYPTPROTECTMEMORY_SAME_PROCESS** scope. In this mode, protected memory is encrypted so that it can only be decrypted by the same process that protected it. The protected memory is not designed for long-term storage and is not a replacement for the vault's file encryption. It is a runtime hardening layer for sensitive data that must temporarily exist while the app is active.

The vault data key is protected in memory after the vault is unlocked. When Secure Vault needs to load records, save records, derive record keys, or perform a vault operation that requires the data key, the key is briefly unprotected, used for the required cryptographic operation, and then protected again. This keeps the vault's root runtime secret sealed by default instead of leaving it constantly exposed for the full unlocked session.

Each TOTP secret is also held in protected memory while the vault is unlocked. The secret is unprotected only at the moment Secure Vault needs to generate a code, compare secrets, copy secret bytes for an internal operation, or export decrypted data after explicit confirmation. As soon as the operation completes, the secret is protected again.

This creates a tactical runtime posture:

1. The encrypted vault file protects secrets at rest.
2. Secure Vault recovers the vault data key using the correct password or a registered passkey before decrypting records.
3. The vault data key is then protected in memory while the vault remains unlocked.
4. Each TOTP secret is also protected in memory between active use windows.
5. Sensitive buffers are cleared when tokens are removed, the vault is locked, the page unloads, or temporary cryptographic material is no longer needed.

Runtime memory protection is a defensive hardening layer, not a claim of absolute memory invisibility. Any secret that must be used by software must exist in plaintext briefly at the point of use. Secure Vault's strategy is to keep those windows narrow, controlled, and purpose-bound: unseal only when needed, execute the mission, reseal immediately, and burn temporary material after contact.

## Creating a New Vault

When no vault exists yet, Secure Vault opens in the **Create or import a vault** state. The main vault workspace remains visually locked, and the creation card becomes the primary interaction surface. This keeps the user focused on establishing the vault boundary before any secrets can be added or viewed.

The create flow presents two password controls:

1. **New vault password**
2. **Confirm new vault password**

Both fields are required. The vault is created only when the two password values match exactly and the password satisfies the required strength rules.

A password strength indicator is shown above the password fields. It gives immediate feedback while the user types, helping them understand whether the password is ready to protect the vault. The password must include:

- At least **6 characters**
- At least **one lowercase letter**
- At least **one uppercase letter**
- At least **one number**

Spaces and symbols are treated as strength bonuses. They are not required, but they improve the displayed strength score.

> [!IMPORTANT]
> Even though the minimum required password length is `6`, it is strongly recommended to use a longer password for better security. A longer password increases the time and effort required for brute-force attacks.

### Unlocking the Tokens vault with a passkey

You can register up to **five passkeys** for a Tokens vault, including an existing vault. Unlock the vault with its password, open **Manage passkeys**, and follow the Windows prompt to add one. The next time the vault is locked, choose **Unlock with passkey** and verify with Windows Hello using your face, fingerprint, or PIN, depending on how Windows Hello is set up.

Passkey unlock requires a provider that supports the **WebAuthn PRF** extension. Windows Hello is the only provider tested for this feature. If your passkey is unavailable, you can still unlock with the vault password.

Use **Manage passkeys** to view, rename, or remove registrations. Passkeys provide another way to unlock the same vault data key; adding or removing one does not re-encrypt your tokens or change how their codes are generated. Changing the vault password does not revoke registered passkeys. Remove any you no longer want to trust.

### Importing an Existing Vault

The create card also includes an **Import vault** action. This gives users a direct recovery path when they already have an existing encrypted vault file. You can import a vault from any location on your device. The imported vault must be in the correct JSON format and must've been previously created by the Harden System Security app. After selecting the vault file, you will be prompted to enter the vault password to unlock it.

> [!TIP]
> Secure Vault can also be used with cloud synchronization by placing the vault file inside a OneDrive-backed folder. Once the vault location is changed to OneDrive, Harden System Security saves all vault updates directly to that location, allowing OneDrive to synchronize the encrypted vault file across your devices.

## User Interface Controls and Navigation

After a vault is created or unlocked, Secure Vault transitions into the main vault workspace. Token creation is available through two primary entry modes:

1. **Paste mode** lets the user add one or more `otpauth://totp/` entries directly from authenticator setup links.
2. **Manual mode** lets the user create a token by entering the secret and related account details manually.

### Adding TOTP Tokens from QR Codes

When the vault is unlocked and Paste mode is active, the **Select QR images** split button provides three ways to select a QR code and add its TOTP token to Secure Vault.

1. **Select QR images** scans one or more image files selected from the device. The file picker supports `BMP, GIF, HEIF, HEIC, ICO, JPEG, JPG, PNG, TIFF, and WebP` images. Use this option when the QR code has already been saved as an image or when several QR images need to be processed together.
2. **Capture from screen** opens the Windows screen capture picker. Select the screen, window, or other available capture source that contains the QR code. Secure Vault captures a frame from the selected source, scans it, and adds the decoded TOTP token when a readable QR code is found.
3. **Select area from screen** lets you draw a box around a QR code shown on your screen. Secure Vault will read the QR code from that selected area and add the account to your vault.

QR import is available only while the vault is unlocked. If the selected content does not contain a readable QR code with a supported TOTP URI, Secure Vault reports the issue without adding a token. Tokens whose secret already exists in the vault are skipped as duplicates.

A search box allows tokens to be filtered quickly by their visible name or notes. This keeps large vaults usable without forcing the user to visually scan every stored entry.

Each token appears as an individual card. A token card presents the current code, the remaining time before rotation, the date the token was added to the vault, and the core actions for that token. The user can copy the active code, manage notes, or remove the token from the vault. Hover over the date to see the exact time the token was added. The date is also included for each token when you export the decrypted vault contents.

Notes provide an optional place to store context for a token, such as account purpose, recovery hints, or environment details. Notes can be added, edited, previewed, or cleared from the token card controls.

Vault-level actions are grouped separately from token-level actions. These controls include locking the vault, changing the vault password, changing the vault location, enabling or disabling auto-lock, clearing all tokens, and exporting decrypted vault contents when explicitly requested.

> [!IMPORTANT]
> Destructive and sensitive actions are intentionally gated. Operations such as deleting the vault, clearing all tokens, removing a token, or exporting decrypted data require a hold-to-confirm interaction. This prevents accidental activation and makes high-impact actions deliberate.

<br>

<div align="center">

<img src="https://github.com/HotCakeX/.github/blob/main/Pictures/Gifs/HardenSystemSecurity-SecureVault-ConfirmationAnimatedButton.gif?raw=true" alt="Harden System Security Secure Vault Confirmation Behavior"/>

</div>

<br>

Auto-lock provides an additional safety layer by returning the vault to the locked state after inactivity. When the vault locks, unlock it again with the vault password or a registered passkey.

Together, these controls keep the interface direct and operationally focused: unlock the vault, find the token, use the code, manage secrets when needed, and lock the vault when finished.

### Side-Channel Isolation Mitigations

You can enable side-channel isolation mitigations in the Secure Vault page by toggling its option. The mitigations are only applied early during app startup sequence so in order for your changes to take effect, you need to restart the app after enabling/disabling that option.

They control mitigation behaviors related to side-channel attack surfaces, including speculative execution behavior and page combining.

| Mitigation | Technical behavior |
| --- | --- |
| SMT branch target isolation | Requests hardware mitigations that prevent cross-SMT-thread branch target pollution while the process is executing in user mode. If the hardware does not support the mitigation, or if the mitigation is disabled system-wide, this setting has no effect. |
| Isolate security domain | Isolates the process into a distinct security domain, even from other processes running under the same security context. This prevents cross-process branch target injection. It also limits page combining to processes within the same security domain, effectively restricting combining to the process itself except for common pages, unless page combining is further restricted. |
| Disable page combine | Disables page combining for the process, including internal page combining within the process itself, except for common pages such as pages made entirely of zeroes or entirely of ones. |
| Speculative store bypass disable | Requests hardware mitigation for Speculative Store Bypass while the process is executing in user mode. This is used to mitigate intra-process Speculative Store Bypass exposure. If the hardware does not support the mitigation, or if the mitigation is disabled system-wide, this setting has no effect. |
| Restrict core sharing | Requests scheduler isolation so threads in the process are not scheduled on the same physical core as threads from another security domain. This policy cannot be enabled on systems where the scheduler cannot provide that guarantee, such as certain virtual machine environments unless the hypervisor reports the absence of non-architectural core sharing. |

These options are designed for high-isolation workloads where the process should reduce exposure to cross-thread, cross-process, or cross-security-domain side-channel vectors. Keep in mind that enabling these mitigations may have performance implications, so they should be used based on the specific security requirements of your environment.

---

## Silos: an encrypted home for your files

<div align="center">

<img alt="image" src="https://github.com/user-attachments/assets/e518ab18-dc42-4665-8985-aa65c5d04382" />

</div>

<br>

Keep tax documents, personal photos, highly sensitive material or an entire project together without leaving loose copies on your drive. A silo is a single `.HSSEncryptedSilo` file that you can store where you choose. Inside Secure Vault, it opens into a familiar folder view. When you lock it, the contents stay encrypted on disk. You can also open an unlocked silo as a drive in File Explorer and work on its files with any app, without extracting them.

### Create, open, and lock a silo

In **Secure Vault > Silos**, choose **New silo**, pick a name and location, set a password, and choose a size. A silo can be up to **100 GB**. You can rename it or resize it later as your needs change, as long as the contents still fit.

To use a silo you already have, choose **Open existing silo** or double-click its `.HSSEncryptedSilo` file in File Explorer. Secure Vault adds it to the Silos list so you can find it again without browsing for the file.

<div align="center">

<img alt="image" src="https://github.com/user-attachments/assets/8b1eb989-4d59-432a-8620-c2a71521f490" />

</div>

<br>

Unlock with your password or a compatible passkey. To go straight to File Explorer, check **Open as drive after unlocking** in the unlock dialog; see [Open a silo as a drive](#open-a-silo-as-a-drive). From **Manage passkeys**, you can add up to five passkeys per silo and rename or remove them later. You can also change the silo password. Choose **Lock** when you're done with one silo, or **Lock all silos** to close access to them together.

### Browse and organize your files

Use **Add files** or **Add folders** to bring content in, and **New folder** to organize it. Switch between **list** and **grid** views, sort by **Name** or **Date modified**, search within the current folder, and see previews of images, SVGs, and videos. Other files show the icon of their type, as in File Explorer. Previews are made in memory and discarded when the silo is locked. When the app is running without administrator privileges, you can also drag files or folders in from File Explorer or drop items onto a folder inside the silo to move them. To move an item to its parent folder, right-click it and choose **Move up one level**.

| Shortcut | What it does |
| --- | --- |
| **Enter** | Open the selected folder, or show the selected file in the [viewer](#view-files-without-extracting-them) |
| **Backspace** | Go up to the parent folder |
| **F2** | Rename one selected file or folder |
| **Delete** | Open the same **Remove** confirmation as the toolbar. Hold for two seconds to confirm. |

### View files without extracting them

Double-click a file, press **Enter**, or select it and choose **Open** to see it in the app's built-in viewer. The viewer decrypts the file in memory while it reads it, so no decrypted copy is ever written to the disk. It decrypts only the part that it's reading, about 1 MB at a time, so even a video of many gigabytes plays without being loaded into memory.

| File type | Formats | In the viewer |
| --- | --- | --- |
| Images | JPG, JPEG, JFIF, PNG, BMP, GIF, TIF, TIFF, ICO, WebP, HEIC, HEIF, JXR, WDP, and SVG | The image fits the window. A bitmap image smaller than the window keeps its own size, and an SVG is scaled to fit. Zoom with the mouse wheel, which zooms around the pointer, or with a pinch, and drag with the left mouse button to move around a zoomed image. HEIF and WebP images need their codecs from the Microsoft Store. |
| Video and audio | MP4, M4V, MOV, 3GP, 3G2, MKV, WebM, AVI, WMV, MP3, M4A, AAC, WAV, WMA, and FLAC | Playback starts at once, with buttons to skip back and forward, rewind and fast forward, change the playback speed, repeat, and stop. The screen stays on while a video plays, and can turn off as usual while it's paused. Playback uses the codecs installed in Windows; a file that can't be played shows why. |
| Subtitles | SRT, VTT, TTML, DFXP, SSA, and ASS | Subtitle files in the video's folder whose names start with the video's name followed by a dot, such as `Movie.srt` or `Movie.en.vtt` for `Movie.mkv`, appear in the player's captions menu. |
| PDF | PDF, including password-protected documents | Shows one page at a time. Use the buttons below the page, which keep turning pages while you hold them, or click the page number and type the page that you want. The mouse wheel scrolls the page, and **Ctrl** + mouse wheel zooms it. A protected PDF asks for its password in the viewer. Only the page on screen is rendered, so long documents don't fill the memory. |
| Text | Plain text, logs, Markdown, JSON, CSV, XML, YAML, TOML, INI and other configuration files, scripts, source code, and RTF | Read-only. Plain text and code keep their columns in a monospace font, and RTF documents keep their formatting. Text files up to 10 MB can be shown. |

For any other file up to 10 MB, choose **Open as text** to show it as plain text, for example a configuration file whose extension the viewer doesn't know.

The viewer opens in its own window above the app, which waits until you close it. The arrow buttons in its title bar, and the **Left** and **Right** keys, show the previous or next file in the folder that the viewer can display, in the order of the list. The full-screen button in the title bar, or **F11**, switches to full screen. While **Screen Shield** is on, the viewer is kept out of screenshots and screen recordings, like the main window. Locking the silo closes the viewer.

| Shortcut | What it does |
| --- | --- |
| **Left** / **Right** | Show the previous or next file. After the last file, it continues from the first. While a text, the page number or password box of a PDF, or the player has the focus, these keys work there instead. |
| **F11** | Switch full screen on or off |
| **Esc** | Leave full screen |
| **Ctrl** + mouse wheel | Zoom a PDF page |

### Extract files and manage your silos

Choose **Extract selected** to save copies of specific files or folders, or **Extract everything** to copy out the whole silo. When running without administrator privileges, you can also drag items out to File Explorer. Extracted copies are no longer protected by the silo, so choose a destination you trust. To use files without making copies, [view them in the app](#view-files-without-extracting-them) or [open the silo as a drive](#open-a-silo-as-a-drive).

Adding files normally leaves the originals in place. If you turn on the setting to delete originals after adding them, Secure Vault waits until all files in the operation are stored successfully. This deletes the source files but does not securely wipe them from disk.

From **Silo actions**, use **Show in File Explorer** to find the container, **Remove from list** to forget it without deleting the file, or **Delete silo** when you no longer want the container or anything inside it.

**Keep a backup of important silos.** Secure Vault uses AES-256-GCM with a separate encryption key for each file and checks the contents as it reads them. Encryption protects your files, but it cannot recover a lost container or repair a damaged copy.

### Open a silo as a drive

Open a silo as a drive to work with its files in File Explorer and in any app, as on any other drive: open a document in its own app, change it, and save it in place, create new files and folders, copy, move, and rename them, and use the right-click menu, including the commands that other apps add to it. Nothing is extracted. The app decrypts and encrypts the silo's blocks on demand while apps read and write, so even a 10 GB file is never copied out of the silo, and the drive never writes anything from the silo to the disk unencrypted.

To open a silo as a drive, unlock it, then choose **Open as drive** from its **Silo actions** menu in the list of silos. You can also check **Open as drive after unlocking** in the unlock dialog, with the password or a passkey.

The drive opens in File Explorer. It gets the first free drive letter, counting down from **Z:**, and **This PC** lists it under **Network locations** with the silo's name, size, and free space. The silo's tile shows the letter, for example **Unlocked, drive Z:**. Up to 8 silos can be open as drives at the same time.

| Silo action | What it does |
| --- | --- |
| **Open as drive** | Opens the unlocked silo as a drive and shows it in File Explorer. If its drive is already open, shows it. |
| **Open drive in File Explorer** | Shows the open drive in File Explorer again. |
| **Close drive** | Saves every change and closes the drive. The silo stays unlocked, so you can work with it in the app again. |

#### The one-time setup

The first time you open a silo as a drive, Secure Vault asks to set up this computer for silo drives. These are settings of the whole computer, so they need administrator approval once. When the app runs without administrator privileges, Windows asks for approval, and only the setup runs elevated. The setup adds:

- The Kerberos realm `HSS.INTERNAL`, with the address of its sign-in service, `127.83.83.1`, in the `KdcNames` registry value (the value that `ksetup /addkdc` writes).
- The server names `silo1.hss.internal` to `silo8.hss.internal` for `127.0.0.1` in the hosts file.
- Their ports, `4445` to `4452`, in the `AlternativePortMappings` policy of the SMB client, because port 445 belongs to Windows' own file server.
- Local intranet zone entries for those server names, for `file://` paths only, so programs on a drive run without the **Open File - Security Warning** prompt. No zone policy is loosened, and files that carry their own Mark of the Web still warn as they should.

Windows uses these settings at once, without a restart. Nothing else changes.

#### Working with files on the drive

- **Saving**: Changes are saved into the silo within about 2 seconds after an app stops writing, about every 5 seconds while it keeps writing, and at once when an app flushes a file. A save never overwrites what the silo saved before. It writes to free space and switches over only at the end, so if the app, Windows, or the power stops unexpectedly, the silo still holds its last saved state, complete and consistent.
- **Mark of the Web**: A file that you downloaded and then copied to the drive still shows **Unblock** in its **Properties**, and Windows still warns before running it. Each file keeps up to 32 alternate data streams, such as the Mark of the Web, with up to 64 KB of data in total; writing more fails with a disk-full error.
- **Deleting**: As on any network drive, files that you delete on the drive don't go to the Recycle Bin. They're deleted permanently.
- **Free space**: The drive's size is the silo's size. When the silo is full, writes fail with a disk-full error. Close the drive and **Resize** the silo to make room.
- **The app's view**: While a silo is open as a drive, the drive owns its contents. The silo's view in the app closes, and opening the silo shows the drive in File Explorer instead. **Resize** and **Rename** are refused until you close the drive, while **Change password** and **Manage passkeys** keep working.
- **Silo format**: The first change made through a drive switches the silo's catalog to format 2, which versions of the app from before silo drives can't open.

> [!NOTE]
> If `BlockRemoteImageLoads` Exploit Mitigation is applied to the `SMSS.exe`, you won't be able to launch executables directly from the Silo drive. [Microsoft Defender category](https://github.com/HotCakeX/Harden-Windows-Security/wiki/Microsoft-Defender) applies that mitigation so if you really need to launch executables from the Silo drive, you can turn that mitigation off from the same [Microsoft Defender category's page](https://github.com/HotCakeX/Harden-Windows-Security/wiki/Microsoft-Defender), or from the Recommended section of the [Exploit Mitigations page](https://github.com/HotCakeX/Harden-Windows-Security/wiki/Exploit-Mitigations).

#### Closing the drive and locking the silo

**Close drive**, **Lock**, **Lock all silos**, **Remove from list**, **Delete silo**, and closing the app all close a silo's drive at once, even with files open in apps; nothing waits for them. The drive's server cuts its connections, and the drive letter is removed. In tests, the whole lock took 44 ms with a file open and an app writing to it, and every write that Windows had confirmed was in the silo, whole.

> [!IMPORTANT]
> Save your work before you close a drive or lock its silo. An app that still has a file open on the drive loses access to it.

If the app ends without locking its silos, for example when it's forcefully ended from the Task Manager, or when Windows restarts, shuts down, or signs you out while a drive is open, the silo keeps everything up to its last automatic save, at most a few seconds before that moment. To keep every change, lock the silo or close its drive first. Until you sign out, File Explorer can still list the drive although it no longer works; disconnect it from its right-click menu. Secure Vault also removes it before it uses that drive's server name, such as `silo1.hss.internal`, again.

#### Silo drive settings

The Silos **Settings** menu has two commands for silo drives:

- **Remove silo drive setup** removes what the one-time setup added to this computer: the realm, the lines in the hosts file, the port mappings, and the zone entries. Entries that the setup didn't add stay as they are, and your silos don't change. Close every silo drive first. Without administrator privileges, Windows asks for approval. Opening a silo as a drive afterwards runs the setup again.
- **Run silo drive self-test** tests the drive's storage engine on temporary silos in your temp folder and deletes them afterwards. It never uses your silos or drives, so it can run while silos are unlocked or open as drives. It checks the file system behavior that apps rely on (sharing modes, delete on close, renames, read-only files, byte-range locks, sparse regions, alternate data streams, and folder listings). Then it runs 1,500 random steps of writes, renames, deletes, and other changes, with saves, remounts, and simulated crashes in between, and checks every file against what it must contain after every remount and crash and every 100 steps. Finally, it reads the result through the app's own viewer, previews, extraction, and resizing, and checks that a silo that is only read through a drive stays in format 1 and that a full silo refuses writes cleanly. The report, with the random seed of the run, is saved as `SiloDriveSelfTest.txt` on your desktop. You can cancel the test while it runs.

> [!TIP]
> To troubleshoot silo drives, set the environment variable `HSS_SILODRIVE_TRACE` to `1` and restart the app. The drive's servers then write a detailed trace to the app's logs.

### How Silos protect your files

<div align="center">

<img alt="image" src="https://github.com/user-attachments/assets/2f70d89a-dfd5-46fb-86bb-33e948034061" />

</div>

<br>

**AES-256-GCM for every block, a separate key for every file, and 3 million password-derivation rounds.** Silos protect both the contents of your files and the catalog that lists them. Your password or passkey unlocks a randomly generated master key; neither is used directly to encrypt your files.

| Protection | Algorithm and parameters | What it does |
| --- | --- | --- |
| Files and catalog | **AES-256-GCM** with fresh random 96-bit nonces and 128-bit authentication tags for each 64 KiB stored block | Encrypts and authenticates data. Each block is bound to its content type, content ID, position, and total block count. Blocks written through a [silo drive](#how-silo-drives-protect-your-files) are bound to a write stamp instead of the total block count. |
| Key separation | **HKDF-SHA3-512** with distinct derivation contexts | Derives keys from a random 256-bit silo master key. Each file has its own encryption key, and the catalog uses a separate key. |
| Password unlock | **PBKDF2-HMAC-SHA3-512**, **3,000,000 iterations**, and a random 256-bit salt | Makes password guesses more costly. The derived key wraps the master key using AES-256-GCM. |
| Passkey unlock | **WebAuthn PRF → HKDF-SHA3-512 → AES-256-GCM** | Uses the output of a compatible passkey to derive a separate wrapping key. Password and passkey unlock recover the same silo master key. |
| Master-key verification | **HMAC-SHA3-512** key commitment, checked with a fixed-time comparison | Checks that the recovered master key matches the commitment stored for that silo. |
| Header damage detection | **SHA3-512** checksum on each of two header slots | Detects corrupted or incomplete header writes. This is an unkeyed checksum, not a signature or a substitute for authenticated encryption. |
| In-memory master-key protection | **Windows `CryptProtectMemory`**, same-process scope | Keeps the retained master key protected between uses. Temporary plaintext key copies are cleared after use. |

<br>

> [!note]
> Use a strong password for your silo.

<br>

### How silo drives protect your files

**Encrypted SMB 3.1.1 and Kerberos on this computer only, and no decrypted copies on the disk.** Silo drives use only what Windows already has. The app serves the silo with its own SMB 3.1.1 file server on `127.0.0.1` and signs Windows in with its own small Kerberos sign-in service (KDC), and Windows' own SMB client maps the drive letter. No driver and no third-party component is involved. Silo drives were tested on hardened systems with SMB 3.1.1 only, NTLM blocked, SMB signing and encryption required, and Credential Guard running.

| Protection | Algorithm and parameters | What it does |
| --- | --- | --- |
| No decrypted copies | Blocks are decrypted and encrypted in memory, on demand | The drive never writes anything from the silo to the disk unencrypted. Its block cache lives only in memory and is cleared, with its keys and the alternate data streams, when the drive closes. |
| Blocks written through the drive | **AES-256-GCM** with a fresh random 96-bit nonce for every block write, and per-file keys derived with **HKDF-SHA3-512** | Each block is bound to its file, its position in the file, and a write stamp: a random 64-bit session ID chosen every time the drive opens, plus a counter that grows with every write. The catalog records each block's stamp, so putting an older copy of a block back in its place fails authentication. Blocks written through a drive and blocks written when the file was added in the app never share a key. |
| Crash safety | Copy-on-write blocks, and a header that switches only after a flush | A block that the saved catalog uses is never overwritten. Saving writes the changed blocks and a new catalog, flushes them to the disk, and only then switches the header, so the silo file always holds a complete, consistent state. |
| Connection | **SMB 3.1.1** only, with **SHA-512** pre-authentication integrity, **AES-256-GCM** encryption, and **AES-GMAC** signing | SHA-512 pre-authentication integrity protects the negotiation and the sign-in, and everything after the sign-in is encrypted and authenticated with AES-256-GCM, even though none of it ever leaves the computer. Nothing weaker is ever used: a client that doesn't offer all of these is refused. |
| Sign-in | **Kerberos** only, with AES encryption types; NTLM blocked | Every drive gets a new random account and a random 256-bit password. They exist only in the app's memory and are handed only to Windows to map the drive. |
| Reach | File server on `127.0.0.1`, KDC on `127.83.83.1` | Drives are served only to this computer. A drive letter belongs to the sign-in session it's mapped into, your File Explorer's, so other accounts signed in to the same computer don't see it. |
| Locking | Every connection cut with a TCP reset, and the drive letter removed with force | Access ends at once, even with files open. Each drive has its own server, so locking one silo leaves the other drives open. |

<br>

> [!IMPORTANT]
> While a silo is open as a drive, the apps that you run can read and change its files, as on any other drive. Apps that open them can also keep data of their own outside the silo, such as temporary files, AutoRecover copies, caches, and recent-file lists. Lock the silo when you're done with it.

<br>
