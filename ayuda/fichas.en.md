# Encrypt a file
claves: payslip, invoice, contract, private, confidential, nobody else, hide, encrypt, protect, pdf, document, photo, picture, only they can read, send a file, password on a file, lock a file
frases: encrypt | file | send a document without anyone else seeing it | send my id to someone | protect a pdf | put a password on a word document | send something private
1. Open **Encrypt** and press *Select files…* (or drag the file onto the window).
2. Choose the recipients: only they will be able to open it. **Tick yourself too** if you want to open it later.
3. Check the details and press *Authorize and encrypt*.
The result is a new file ending in `.crp`, next to the original. That is the one you send.

# The original after encrypting
claves: still there, the old one, the previous file, original, delete, erased, disappears, left unencrypted
frases: the old file is still there | is the normal file removed | now I have two files
Encrypting creates a new `.crp` file and **does not delete the original**, which stays where it was, unencrypted.
If you do not want it there, press *Delete the originals…* after encrypting. CRYPTON first checks that you can open the `.crp` and that it holds the same content; if anything differs, it does not delete it. The button only appears if you included yourself as a recipient. The file does not go to the recycle bin, and even so a deleted file can sometimes be recovered from the disk.

# Encrypt several files or a folder
claves: folder, several, photos, many, batch, whole, multiple
frases: I have a lot of documents | one by one | all the photos at once | a pile of files
Yes. In **Encrypt** you can choose several files or a whole folder. Each file is encrypted into its own `.crp`, next to the original. If one fails, the process stops there and the earlier ones stay correctly encrypted.

# Open or decrypt a .crp file
claves: open, decrypt, read a file, view a file, container, unlock a file, crp, received, someone sent me
frases: decrypt | open | crp | what do I open this with | I got a strange file | how do I read what they sent me | decrypt a file
1. Open **Decrypt** and press *Select containers…*, or drag the `.crp` onto the window. If you installed CRYPTON, double-clicking works too.
2. Press *Verify authenticity*.
3. Choose where to save it and press *Authorize and decrypt*.
It only works if the file was encrypted for you. If it is a message, open it in **Messages** › *Open received file…*.

# Read a text without saving it
claves: without saving, no trace, just read, just look, without downloading, text, note
frases: read without saving | see the text without creating a file | leave no copy on the computer
1. In **Decrypt**, choose the `.crp` and press *Verify authenticity*.
2. Press *Read without saving*.
It works for texts of up to 256 KiB, such as a note or a `.txt`; not for PDF, Word or photos. It is not saved to disk, cannot be copied and disappears when you close it, change section or the session locks.
ver: Encrypt a note | The decrypted file

# Encrypt a note
claves: note, notes, write down, notepad, jot
frases: a secret note | write down something secret | write a text and encrypt it | keep a private note
1. In **Encrypt**, press *Write a note…* and type.
2. Choose the recipients. If it is for you, tick yourself.
3. Press *Choose where to save it…* and then *Authorize and encrypt*.
The text is not saved to disk before it is encrypted. If the session locks first, it is lost.
ver: Read a text without saving it | Encrypt just for me

# A .crp that is not for me
claves: not for me, cannot open, identity not authorized, someone else's, belongs to another person, crack
frases: no active local identity can open this container | identity not authorized | open somebody else's file
It cannot be opened. Only the recipients chosen when it was encrypted can open a `.crp`, and there is no master key. If it should be for you, ask the sender to encrypt it again choosing you as a recipient, with your current identity.

# I forgot my password (credential)
claves: slipped my mind, cannot get in, cannot log in, cannot sign in, forgot, forgotten, forget, do not remember, lost my password, recover, password, credential, reset
frases: password | credential | the password | I don't know what I typed to get in | I can't remember the password | I have forgotten it | recover my account
**CRYPTON has no way to recover a forgotten password.** This is on purpose: there is no recovery key. There are only two ways out:
- sign in with **another administrator account** of the same store, if you created one;
- restore a **backup whose password you do remember**.
If you have neither, you need to create a new store and identity and ask people to send you the files again.

# Someone has seen my password
claves: knows my password, colleague, seen, change the password, new password, modify, change credential, spied, watched me type
frases: my ex knows my password | they caught my password | I want to change my password | set another password
1. Go to **Settings**, type the current one and the new one, and press *Change credential*.
2. Make a new backup. **Old backups still open with the old password**: destroy them.
3. If you changed it before version 1.5.0, change it again: that change protected less.
If they could also have copied your data, renew or revoke your identity in **Identities**.

# Choose a good password
claves: good password, strong, secure, long, phrase
frases: which password should I use | is my password strong | how many characters does it need
Use a long phrase of unrelated words; the minimum is 8 characters. In **Settings**, *Suggest a phrase* offers one and the meter guides you. **Never type it into this help** or into any program other than CRYPTON.

# Key file (second protection)
claves: second factor, lose the key file, lost the key file, second protection, besides, key file, double, extra
frases: two factor | something more to sign in | I lost the key file | protect my account more
It is a file needed in addition to the password. Create it in **Settings** › *Key file (second factor)* › *Create key file…*. Keep it on another device, never on the same USB drive as CRYPTON, and make a copy: **if you lose it, the account does not open**.

# Make a backup
claves: backups, how often, where to keep the backup, backup, safety copy, save backup
frases: backup | backups | should I back something up | save my keys | I don't want to lose anything | how often should I make backups
1. Sign in as administrator and go to **Settings** › *Backups*.
2. Press *Save backup…* and keep it on another device.
3. Check it with *Check backup…*.
Do not keep it next to the password. Make a new one when you change identities, contacts or password. Conversations in Messages are not included. CRYPTON uploads nothing to the internet: backups are made by hand.

# Restore a backup
claves: move everything, broken, disk, migrate, restore, recover from backup, broke, failure, hard drive, format, new computer, another computer, switch computers
frases: I am changing computers | my computer broke | I have a new laptop | recover my data from the backup
Open CRYPTON on the new computer, choose *Restore a backup*, select the file and type the password the account had when you made the backup. *Check without restoring* tests it without writing anything.

# Add a contact
claves: add, friend, contact, import, person
frases: contact | contacts | add a friend | add someone | they gave me a cid file | how do I give them my identity
1. Ask that person for their identity file, which ends in `.cid.json`. They get it from **Identities** › *Export public…*. It contains no secrets.
2. In **Identities**, press *Import contact…* and choose it.
3. Press *Fingerprint…* and check the 16 words together by phone or in person.
Now you can choose them as a recipient.

# The other person needs CRYPTON
claves: my contact, have it, installed, the other person, both of us, too
frases: my mother does not have crypton | can it be opened without the program | send to someone who does not have it | one with a password
Yes. To open what you send, they need CRYPTON and their own identity. Before you encrypt anything for them, they have to give you their identity file (`.cid.json`).

# The fingerprint: the 16 words
claves: really, really him, really her, impersonate, pretend, fake contact, fingerprint, tell my fingerprint, 16 words, sixteen, words, check, verify a contact, qr
frases: fingerprint | do I have to tell anyone my fingerprint | compare some words on the phone | how do I know it is really them | pretending to be my contact | unchecked contact
They let you check that the identity you received really belongs to that person and nobody swapped it on the way. Call them, have them read you their 16 words and compare them in **Identities** › *Fingerprint…*. If they **all** match, press *Mark as checked*. If any differs, do not encrypt anything for them. Do not use the same channel the file came through.

# Create your identity
claves: what is an identity, just installed, where do I start, new, identity, create identity, first time, begin, first steps, getting started
frases: identity | start | it is my first time | I am lost | where do I start | I just installed it | what is an identity
An identity is a pair of keys with a name: the public one is shared and the private one never leaves the store. Create it in **Identities** › *Provision own identity*, typing a name and pressing *Create*. The first time, **Home** › *First steps* guides you to create it, make a backup and encrypt a test file.

# Find out who sent a file
claves: did they really send it, check who, who, signed, unsigned, signature, authorship, sender, authenticity, sent
frases: the name of the sender is not shown | it says unsigned | who sent me this
Look at *Authorship* when verifying or decrypting:
- **signed by…**: that contact signed it;
- **unsigned**: there is no way to know who created it;
- **unknown identity**: the signature is valid, but you do not have that person as a contact.
Being sure they are who they say depends on having checked their fingerprint.

# Send a message
claves: message, write, sent messages, reread, send, secret, conversation, talk, chat
frases: message | messages | is there a chat | write to someone | talk in secret | reread what I sent | I closed the message without saving it | I lost what I was writing
CRYPTON sends nothing over the internet: it creates files and you carry them by email, USB or any way you like.
1. Exchange identities and check the fingerprints.
2. The other person presses **Messages** › *Create card…* and gives you that file. Open it with *Open received file…*.
3. Choose the contact, write and press *Encrypt and save file…*. Give them the `.crp`.
What you send is not kept: you will not be able to read it again.

# Read, delete or keep a message
claves: delete message, read, close, keep, show the text
frases: delete a conversation | I want to keep a message | see the text I received
Open it with **Messages** › *Open received file…* and press *Show the text*. Then *Close and delete* removes it and *Keep* stores it sealed in your store.

# I cannot send more messages
claves: used up, ran out, finished, how many messages, card, limit, 8 messages, 90 days, cannot send
frases: there are no one-time keys left for this contact | I ran out of messages | ask for a new card
Each card allows 8 messages in a row without a reply and lasts 90 days. It is renewed when the other person replies or gives you a new card.

# Groups
claves: several friends, at once, everyone, three, group, several people, members
frases: send the same to several people | talk to three friends | the whole gang | how many people fit
**Messages** has groups of up to 16 people, including you. One file is created for each member, and each of them must be your contact and have given you a card. Check which file is for whom: the name does not say.

# Use CRYPTON from a USB drive
claves: usb, pen drive, exfat, fat32, format, portable, work, carry, another computer, stick
frases: usb | usb stick | carry it on a usb stick | which format does the usb need | is it installed or not
Yes. Copy the whole CRYPTON folder to a USB drive formatted as **exFAT**, without adding or removing anything, and open `bin\windows-x86_64\crypton-desktop.exe` (on Linux, `./crypton-desktop` from `bin/linux-x86_64`). Your data is kept on the USB drive. Use it only on trusted computers where you have permission: Windows records that a program was run, and an infected computer can see what you type.

# My USB drive or computer was stolen or lost
claves: lost the usb, took my laptop, theft, missing, stolen, robbery, thief, robbed
frases: they took the computer | I left the usb on the train | it was taken from me
Without your password (and the key file, if you use one) your account cannot be opened, although whoever has it can try passwords without limit.
1. Restore your backup on another computer.
2. If they could have seen your password or it was short, change it and **revoke** your identities in **Identities** › *Revoke…*.
3. Send the revocation file to your contacts and create a new identity.

# The antivirus blocks CRYPTON
claves: antivirus, quarantine, avast, norton, kaspersky, threat, blocks, will not let me open, does not open, 360, defender, no access
frases: antivirus | avast deletes it | it puts it in quarantine | it says it is a trojan | the program has disappeared
This can happen because it is a little-known program. **Do not turn off the antivirus or exclude the whole USB drive.**
1. Check your CRYPTON from another copy you trust: **Guardian** › *Check another copy of CRYPTON*, or `crypton medium verify --root <folder>`.
2. Only if it is intact, add `crypton-desktop.exe` and `crypton.exe` to the antivirus trusted list.

# Windows warns about an “unknown publisher”
claves: unknown publisher, windows protected, smartscreen, virus, warning
frases: windows protected your pc | a blue screen appears when opening it | it does not recognize the program
It appears because the programs do not carry a code signature that Windows recognizes. The warning does not say it is a virus, but it does not say it is not one either: before going on, check that your copy is the original one from another CRYPTON you trust, in **Guardian** › *Check another copy of CRYPTON*.

# The software is altered or needs repair
claves: altered, tampered, repair, intact, code 8, damaged, foreign library
frases: the software on this medium is not intact | foreign file next to the programs | there are libraries that are not from CRYPTON
**Do not type your password into a program that warns it is altered.** Check it from another copy you trust, in **Guardian** › *Check another copy of CRYPTON* or with `crypton medium verify --root <folder>`. Repairing does not need your password and does not touch your data. If you do not know where the change came from, download the package again into a new folder.

# Linux: permission denied or it does not open
claves: linux, permission denied, glibc, mint, chmod
frases: linux | it does not start on ubuntu | it does not run on linux
- **Permission denied:** the USB drive is FAT32 or the permission was lost when copying. Use exFAT or, if it is on the disk, run `chmod +x crypton crypton-desktop`.
- **GLIBC not found:** your Linux is too old; use a more recent version.

# The screenshot comes out black
claves: screenshot, black, screen recording, print screen
frases: I cannot take a screenshot | it looks black when I share my screen
This is on purpose. On Windows, CRYPTON does not appear in screenshots, recordings or shared screens. If you need it, untick *Hide CRYPTON from screenshots* in **Settings**. Messages, notes and open texts are always hidden.

# The text is hidden when I switch windows
claves: hidden, covered, blank, another window, switch window, focus, behind
frases: hidden while you use another window | my message disappears when I click on another program | copy by hand while looking at the text
This is on purpose, so that someone looking at your screen does not read it. Messages, notes, open texts and the suggested phrase are hidden while you use another program and come back when you return to CRYPTON: you lose nothing. If you need to have them in view, untick *Hide messages, notes and open texts while using another window* in **Settings**. It does not protect against a malicious program.

# What I copied disappears from the clipboard
claves: clipboard, paste, copy and paste, ctrl v, win v, clipboard history, 30 seconds
frases: I cannot paste | nothing is pasted | what I copied is gone | it does not appear in the clipboard history
On Windows, what you copy from CRYPTON is removed from the clipboard after 30 seconds, and also when the session locks or you close the application. It does not enter the Win+V history or the cloud. If you needed it, copy it again. If you copy something else in the meantime, CRYPTON does not touch it. While it is there, another program can read it.

# Automatic session lock
claves: kicks me out, logs me out, session open, longer, session, lock, asks for the password again, sign in again, inactivity, time, minutes, closes by itself
frases: it kicks me out of the program | the session closes by itself | it asks me to sign in again | stop it from locking | the session locks in
The session locks by itself after 5 minutes without activity. In **Settings** › *Lock without activity after* you can choose 1, 2, 5, 10 or 15 minutes; it cannot be turned off. CRYPTON warns you 30 seconds before: to continue, move the mouse or press a key. It also locks when you remove the USB drive and, on Windows, when you lock or suspend the computer. To lock it at once, press **Ctrl+L**. If you left decrypted files on the disk, the sign-in screen says how many.

# The power went out while decrypting
claves: suddenly, in the middle, halfway, hung, shut down, power, outage, off, cut, interrupted, leftover, tmp, crashed
frases: the battery ran out | it closed suddenly | crypton tmp file | leftovers of interrupted operations
An **unencrypted** leftover may remain in the folder where you were going to save the file (`.crypton-….tmp`). Decrypt again into **that same folder**: CRYPTON warns you and offers *Delete the leftovers*.

# Accounts: administrator, user and operator
claves: administrator, create account, husband, wife, family, another person on my computer, user, operator, role, accounts, difference, several people same computer
frases: account | accounts | create another account | let my family use it | what can each one do
- **User:** encrypts, decrypts, verifies and changes their password.
- **Administrator:** also manages identities, contacts, backups and accounts.
- **Operator:** only diagnoses; has no access to any key.
It is a good idea to have two administrator accounts. Create them in **Settings** › *Accounts and roles*.

# Post-quantum protection
claves: quantum, postquantum, post-quantum, future
frases: quantum computers | no post-quantum key
It is extra protection in case, years from now, a quantum computer could open what is copied today. It is **experimental** and only worthwhile for something that must stay secret for a long time. You tick it when encrypting, and all recipients need a recent identity.

# Uninstall CRYPTON
claves: remove it from the computer, delete the program, lose my things, uninstall, uninstalled, remove program, lose keys
frases: remove the program | do I lose my things if I delete it
Uninstalling **does not delete** your keys: they stay in `%APPDATA%\CRYPTON`. If you install it again, you sign in with the same password.

# It works without internet
claves: uploaded, server, upload, sent to the internet, internet, connection, network, cloud, online, sync, wifi, offline
frases: I have no coverage | are my files uploaded somewhere | do I need wifi | does it send data to anyone
CRYPTON works offline. It does not connect to the internet, uploads nothing to the cloud and does not sync computers.

# Supported systems
claves: version, ipad, phone, chromebook, windows, linux, mac, iphone, android, mobile, app, compatible, tablet
frases: does it work on mac | does it work on a samsung | I have an ipad | is there a phone app
CRYPTON is for computers with **Windows** or **Linux**. There is no version for iPhone, Android or Mac.

# Is it secure? Can I use it with real data?
claves: trust, guarantee, safe, secure, security, reliable, legal, hack, impossible, break, real data, clients, medical, company, audited, real information
frases: has any expert reviewed it | can I trust it | can it be broken | is it good for my company
**Do not use it yet with real or sensitive information.** CRYPTON has not passed an external audit and is not certified, and no program is impossible to break. Nor does it protect you if the computer is infected. Use it to try things out and learn.

# Renew or revoke an identity
claves: renew, revoke, rotate, expire, new identity, cancel, invalidate
frases: cancel my identity | my keys were stolen | does the identity expire
- *Renew…* replaces your identity with a new one, vouched for by the previous one. Send your contacts the change file; what you received before still opens.
- *Revoke…* cancels it forever. Use it if your keys were stolen: that identity will no longer open even old files.
- *My key was stolen…* appears on an identity you have already renewed. It creates a notice so that your contacts stop trusting the old one.
Both are in **Identities**.

# What CRYPTON is and what it is for
claves: what is it, what is it for, how does it work, explanation, purpose
frases: what does this program do | I don't understand what it is for | why use it
CRYPTON encrypts files and messages so that only the people you choose can open them. It works on your computer or from a USB drive, offline and without internet accounts. It is a personal learning project, **not audited**: do not use it yet with real information.
ver: Create your identity | Encrypt a file | Words CRYPTON uses

# Words CRYPTON uses
claves: means, meaning, word, dictionary, what is a container, store, card, credential, glossary
frases: what is a container | what is the store | what does credential mean | what is a card | I don't understand that word
- **Credential:** your account password.
- **Store:** where CRYPTON keeps your keys, protected with the credential.
- **Identity:** your keys with a name. One part is shared and the other is not.
- **Container:** an encrypted file, ending in `.crp`.
- **Fingerprint:** 16 words that tell one identity from another.
- **Card:** the file that lets someone write messages to you.
- **Revoke:** cancel an identity forever.
- **Medium:** the USB drive or folder CRYPTON is used from.

# Encrypt just for me
claves: just for me, for myself, only me, without sending, own use, keep encrypted
frases: I want to protect my things | encrypt without sending to anyone | keep my files encrypted | hide files on my computer | compromising photos | so they don't find it on my computer
In **Encrypt**, choose only your own identity as the recipient. Nobody else will be able to open it. Remember:
- the unencrypted original stays where it was until you delete it;
- without your password and without a backup, **you will not be able to open it either**.
ver: The original after encrypting | Make a backup

# Send the .crp by email, WhatsApp or the cloud
claves: whatsapp, email, mail, gmail, drive, dropbox, telegram, attach to an email, send encrypted
frases: how do I send it | can I upload it to drive | send it by email | pass on the encrypted file | can they snoop on what I send | can whatsapp read it | does the mail service see what is inside
Yes. You can send it any way you like: CRYPTON does not send it, you do. Send it as a **document** and make sure you pick the one ending in `.crp`, not the original. The service you use will see the name, the size and who you send it to, but not the content.
ver: What an encrypted file reveals | The other person needs CRYPTON

# What an encrypted file reveals
claves: visible, file name, hide the name, size, metadata, hide recipients, how many recipients
frases: do they know who it is for | can the name be seen | I don't want the name to be seen | what can a stranger see | hide who I send it to
Whoever has the `.crp` sees the **file name**, its size, whether it is signed and how many recipients it has. They do not see the content or who it is for. If the name says too much, tick *Hide the file name* before encrypting: the `.crp` will be called `document-` and some random letters. The extension is kept, and the recipient will not see the original name either. To avoid showing the number of recipients, tick *Hide how many recipients there are*.

# Size and quantity limits
claves: maximum, limit, size, how big, large, gigabytes, video, weigh, how many recipients
frases: does a movie fit | very large file | how many people at most
- **Files:** the guide does not set a maximum size. You need free space, because the `.crp` is a new file almost as large as the original.
- **Recipients:** up to 64 per file.
- **Messages:** up to 16 attachments and 32 MB in total.
- **Message groups:** up to 16 people, including you.

# Sign what I send
claves: sign, signing, signature, sending identity, prove it is me
frases: let them know I sent it | add my signature | how do I turn on the signature
When encrypting, choose your name in *Sending identity*. Whoever can open the file will see that you signed it; others do not see who signs. To trust your signature, they must have checked your fingerprint first. It is not valid as a legal signature or before third parties.
ver: Find out who sent a file | The fingerprint: the 16 words

# Check a file without opening it
claves: check a crp, verify integrity, without opening, is it fine, containers
frases: see if the file arrived well | verify without decrypting | know if it is complete
In **Containers**, press *Open container…* and then *Verify integrity*. It writes nothing to disk. It can only be fully checked if the file is addressed to you; otherwise you will only see its public data.

# The decrypted file
claves: decrypted, where is it saved, left open, unencrypted, after decrypting, where is it
frases: where did it go | I cannot find what I decrypted | is it protected after opening it | delete what I decrypted
It is saved in the folder you choose in *Save to*; if you do not change it, next to the `.crp`, with the same name without `.crp`. **It is left unencrypted**, like any normal file. Delete it when you no longer need it and keep the `.crp`. Until you close CRYPTON, **Home** and **Decrypt** show *Files you have left unencrypted*, with a button to delete each one, and it warns you on closing if any remain. Bear in mind that a deleted file can sometimes be recovered from the disk.

# Take away someone's access
claves: remove access, stop sending, no longer want, withdraw, kick out, former employee
frases: so they can't open my files any more | I fell out with someone | they no longer work with me | cancel a file I sent | can they forward it | I sent the wrong file | I sent it to the wrong person | undo sending
**What you already sent cannot be withdrawn:** whoever was a recipient can still open it and also pass the content on to others. From now on, do not tick them as a recipient and take them out of your groups. An administrator can delete them from the contacts.
ver: Delete a contact | Groups

# Delete a contact
claves: delete contact, remove contact, erase contact
frases: remove a person from the list | I have a duplicate contact
In **Identities**, find the contact and press *Delete*. An administrator account does this. Deleting them does not stop them from opening what you already sent. If you think their keys were stolen, deleting is not enough: use *Revoke…*. A revoked contact cannot be imported again.

# Use CRYPTON on several computers
claves: several computers, two computers, desktop and laptop, both, home and work, sync
frases: have it in two places | use it at home and at the office | share my account between computers
CRYPTON does not sync computers. The simplest way is to carry it on a **USB drive**, with all your data inside. You can also restore a backup on the other computer, but what you change on one does not reach the other. **Do not use Messages with the same identity on two computers:** the conversation stops working.
ver: Use CRYPTON from a USB drive | Restore a backup

# Attach a file to a message
claves: attach, attachment, photo in a message, inside a message, file in message
frases: send a photo with the message | save an attachment
In **Messages**, while writing, press *Attach…*. Up to 16 files and 32 MB in total fit. The recipient can save it with *Save unencrypted…*; that copy is left unprotected. For something larger, use **Encrypt**.

# A message does not open
claves: message already opened, already received, expired, conversation closed, addressed to another identity, message key does not exist
frases: that message had already been opened | I cannot open the message | the message has expired | I get an error opening a message
- **Already opened:** each message opens only once. If you kept it, it is in the conversation.
- **Addressed to another identity:** in a group, you were given another person's file.
- **It is dated in the future:** the clock of one of the two computers is wrong. Correct it and, if it was the other person's, ask them for a new card.
- **Damaged conversations:** in **Messages**, press *Delete the damaged ones…* and ask those contacts for a new card.
- **The key does not exist or has expired:** more than 90 days passed, the conversation was closed or it belongs to another installation. Hand over a new card and ask them to write it again.

# I lost the file of a message I sent
claves: save again, lost the message, resend, did not arrive
frases: my message did not arrive | I deleted the file before sending it | create the message again
In **Messages**, open the conversation and press *Save again…*: it creates the same file again. It does not let you read again what you wrote.

# Very sensitive messages: two computers
claves: two computers, very sensitive, isolated computer, maximum protection, air gap
frases: the most protected way to write | write on a computer without internet
The way with the least risk is to write and read on a computer **that never connects** to the internet, and use another only to send the `.crp` files, moving them with a USB drive. Both people have to do it. The steps are in `docs/dos-equipos.md` (in Spanish), inside the CRYPTON folder.

# My computer may be infected
claves: infected, virus on my pc, malware, trojan on my computer, keylogger, hacked
frases: I have a virus | they spy on my computer | is it dangerous to use it on a strange computer | they are spying on us | someone controls my computer
**Do not use CRYPTON on that computer.** A malicious program can see your password and everything you open, and no encryption prevents it. Clean or reinstall the computer. If you already used it there, change the password from a trusted computer and **revoke** your identities.
ver: Renew or revoke an identity | Someone has seen my password

# Guardian
claves: guardian, diagnosis, recommendations, alerts, status
frases: what is guardian | what is guardian for | I get a recommendation | is it an antivirus
It is the section that watches the state of CRYPTON: whether the program is intact, a backup is missing, the disk is nearly full… It warns and suggests solutions, but does nothing without your confirmation. **It is not an antivirus** and does not use artificial intelligence. *Check now* repeats the checks.

# Clear the traces on a computer
claves: traces, clear trace, usage traces, internet cafe, someone else's computer, history, clean
frases: so nobody knows I used it | delete traces of having used the program | what does it leave on the computer
In **Guardian**, press *Clear CRYPTON traces*: it deletes the CRYPTON entries in the graphics card cache and in MuiCache. **It does not delete everything:** Windows keeps other records of the programs that were run and the USB drives that were connected. Use it only on computers where you have permission.

# Update CRYPTON
claves: update, upgrade, latest version, new version
frases: how do I install the new version | does it update itself | is there a newer version
CRYPTON does not update itself or tell you about new versions, because it does not connect to the internet.
1. Make a backup.
2. Download the new package only from the official page.
3. If you use it from a USB drive: `crypton medium install --from <package>\CRYPTON --to <usb>\CRYPTON`. It only accepts signed, more recent packages and does not touch your data.
ver: Download CRYPTON safely | Check whether a CRYPTON is authentic

# Download CRYPTON safely
claves: download, get it, original, fake, official page, github
frases: where do I download it | how do I know it is the good one | where is the official website
Download it only from its official page: `github.com/javierespejoCodex/CRYPTON`, section *Releases*. Do not use copies from other websites or groups. Compare the hash of the file with the one published in `SHA256SUMS`. If you already have a CRYPTON you trust, use it to check the new one. The first time there is nothing to compare it with: a fake program could claim to be authentic.
ver: Check whether a CRYPTON is authentic

# Check whether a CRYPTON is authentic
claves: authentic, check a copy, check the usb, check the package, genuine, tampered with, another copy
frases: is this usb the original | someone gave me crypton on a usb | check the package before using it | has anyone changed the program
1. Open a CRYPTON **you already trust** and go to **Guardian** › *Check another copy of CRYPTON*.
2. Press *Choose the folder…* and pick the CRYPTON folder on the USB drive or in the unzipped package. Nothing in it is run.
3. If it says it is authentic, it is signed with the CRYPTON key and no program has changed. If it says not to use it, do not open it.
The result is only as good as the CRYPTON you check with. It does not check the installer or the help page.
ver: Download CRYPTON safely

# Price and license
claves: price, cost, free, pay, license, commercial, share the program, give to a friend, code
frases: how much is it | do I have to pay | can I give it to a friend | can I use it in my business | can I copy the code | install it at the office | install it for my neighbor | is it legal
It is **free** for personal, educational or trial use, non-commercial. It may not be modified, sold or redistributed: to share it, pass on the link to the official page. It is offered without warranty. The full terms are in `docs/LICENSE`, inside the CRYPTON folder.

# Report a problem or ask for help
claves: problem, error, support, help, contact the author, report, bug
frases: error | help | I found a bug | who do I tell | is there technical support | how do I contact you
There is no phone or support service: a single person maintains it in their spare time. Problems are reported on the official GitHub page. If it is a **security** problem, use *Security › Report a vulnerability* and do not give details in public. Never send passwords, keys or personal files.

# Language, text size and dark mode
claves: language, english, spanish, letters, text size, dark, light, appearance, theme, font
frases: put it in spanish | the text is very small | change the colors | I can't see well
In **Settings** › *Preferences* you can change the language (Spanish or English), the text size and the light or dark appearance. This help uses the same language.

# Keyboard shortcuts
claves: keyboard, shortcuts, keys, ctrl
frases: use it without a mouse | which keys are there
- **Ctrl+1** to **Ctrl+8**: change section.
- **Ctrl+L**: lock the session.
- **F1**: open or close the help.
- **Tab**: move between controls; **Space** or **Enter** activates them.
- **Esc**: close a dialog.

# Wrong password or access locked
claves: wrong password, incorrect credential, authentication failed, access temporarily locked, failed attempts, wait, locked out
frases: access temporarily locked after failed attempts | it locked my account | it says the password is wrong | how long do I have to wait
After 3 failures you have to wait, and the wait grows with each new failure up to one hour at most. Meanwhile, check Caps Lock, the keyboard language and that you chose your account. It is the password of the **account**, not the name of your identity. If you use a key file, it must also be the right one. An administrator can unlock another account in **Settings** › *Accounts and roles*.
When you sign in, CRYPTON tells you how many failed attempts there were since the last time, including your own. If it was not you, change the password. It does not detect someone who copied your data and tries on another computer.
ver: I forgot my password (credential)

# The file is altered, cut short or damaged
claves: corrupt, damaged, altered, truncated, integrity, malformed, integrity failure, broken file
frases: integrity or authenticity failure | malformed container | it says it is corrupt | the file is not valid | it does not pass verification | error when decrypting
The `.crp` did not arrive as it left: the download was cut, the USB drive got damaged or someone changed it. CRYPTON writes nothing and **it cannot be repaired**. Download it again or ask them to send it again, preferably another way. If it always happens with the same person, find out together by phone what is going on.

# Unsupported version
claves: unsupported version, format version, unsupported suite, old version
frases: unsupported CRP format version | it asks for a newer version | it does not recognize the format
That file was created with a version of CRYPTON different from yours, usually a newer one. Update CRYPTON and try again. Newer versions do open old `.crp` files.
ver: Update CRYPTON

# The file already exists
claves: already exists, destination, overwrite, replace
frases: the destination file already exists | it won't let me save over it
CRYPTON does not replace a file without asking. Change the name or the destination folder, or tick *Overwrite the destination if it already exists* if you are sure you do not need the previous one.

# Your account cannot do that
claves: role, permission, not allowed, does not appear, missing button
frases: your role does not allow this operation | a section does not appear | I can't see the button | only the administrator can | the backup option is missing | I cannot import contacts
Some tasks are only for the **administrator**: creating identities, importing contacts, making backups and managing accounts. Sign in with an administrator account or ask someone who has one to do it. Sections your account cannot use do not appear.
ver: Accounts: administrator, user and operator

# Another program has changed the store
claves: another program, store changed, two windows, at the same time, repeat the operation
frases: another program changed the key store in the meantime
Another CRYPTON window or terminal was saving at the same time. Nothing was lost or saved: repeat the operation. If it happens again, close the other CRYPTON windows.

# Outdated revocation list
claves: revocation list, outdated, encrypting to contacts blocked, recent list, authority
frases: encrypting to contacts is blocked until a recent list | outdated revocation list
This only happens if your organization uses a **revocation authority**. Your latest list of cancelled identities is too old: it warns after 7 days and after 30 it blocks encrypting to contacts. Ask for the new list and apply it in **Guardian** › *Apply revocation list…*. Encrypting for yourself and decrypting still work.

# Low disk space
claves: space, disk full, no room, does not fit, input/output error
frases: there is little space left and saving may fail | the disk is full
Free up space before encrypting, decrypting or making backups. Encrypting needs, besides the original, almost the same space for the `.crp`. An “input/output error” can also come from a USB drive that is disconnected, damaged or write-protected.

# Advance revocation certificate
claves: certificate, advance, just in case, safe box
frases: what is the certificate button for | prepare in case I am robbed
It is a file that lets you **cancel your identity even if you can no longer sign in**, for example if your computer is stolen. Create it in **Identities** › *Certificate…*. Keep it away from the computer and with care: whoever has it can cancel your identity, but not read anything or impersonate you.

# Let someone else in if something happens to me
claves: inheritance, die, death, pass away, family, emergency, if something happens to me, will
frases: how does my family open it if I die | leave someone access | in case I have an accident
CRYPTON cannot open your account for anyone, so it has to be prepared beforehand. Two ways:
- create a **second administrator account** for that person, with their own password. They will be able to open the same as you from that very moment;
- leave the password in a sealed envelope or a safe and, **in another place**, a backup (and the key file, if you use one).
ver: Accounts: administrator, user and operator | Make a backup

# Who makes CRYPTON
claves: author, who makes it, who is behind, company, creator, artificial intelligence, student
frases: who is behind this | who programmed it | is it from a company | is it made with ai
It is a personal project by a Computer Engineering student, made with the help of artificial intelligence and with no link to any company or organization. The code can be seen at `github.com/javierespejoCodex/CRYPTON`. Nobody from outside has audited it yet.
