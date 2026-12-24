# Saved runs on Windows: how to open the files

A proposal, nothing built. "Tried" means seen on one Windows 11 (NTFS, a user without administrator rights) with a small program that is not in this repository.

On Mac and Linux `src/runs.rs` opens the folder once and then only works below it (`openat`). So nobody can swap a folder or put a link in the way between a check and its use. Rust's standard library has no such calls for Windows.

## What holding a folder does, and what it doesn't

An open folder can be held so that nobody may move or remove it: `share_mode` without `FILE_SHARE_DELETE`, in safe Rust. Tried:

- With `zesty` and `runs` held, renaming or removing either is refused (error 32), and so is renaming the folder above them (error 5).
- That counts only if the folder is opened to read its list. Opened for its attributes alone, it could be renamed.
- **An empty folder that is held can still be made a link where it stands.** Files made by its path then land in the other folder. With one file in it Windows refuses (error 145), and that file, held in the same way, can't be removed or renamed.
- **A link above it can be pointed elsewhere meanwhile,** and paths through it go along. The real path, asked from the open folder, still leads to the right one.
- A folder can't be locked itself. It needs a lock file, as `private::hold` has already.

## Three ways

Lines are estimates for the store alone, without tests. It has about 165 on Mac and Linux.

| | How | New lines | New dependencies |
|---|---|---|---|
| **A. cap-std 4.0.3** | A folder as an object, files opened below it | About 100 | 8 packages in 9 versions, some 26,000 lines, only for Windows |
| **B. `NtCreateFile` ourselves** | As `openat`: a name below an open folder, `OBJ_DONT_REPARSE` against links | About 230, half of them unsafe, in `win/` | None |
| **C. Hold the folders, then use paths** | The steps below | About 160, some 40 unsafe, in `win/` | None |

**A** opens files as B does. But by its source it lists, renames and deletes by the folder's path, and holds the folder for that as C does. It has no lock and no rename that refuses to replace. Whether an empty folder fools it too was not tried.

**B** is the closest to Mac and Linux. Below its first folder it needs none of C's steps 1 to 4. Tried: opening below a folder that was moved away meanwhile, refusing a junction also in the middle of a name, renaming below the folder without replacing. When the open folder itself was made a link, making a file below it failed, and nothing landed elsewhere. Microsoft describes `OBJ_DONT_REPARSE` and opening below a folder, but I found no page on the two together. Listing and deleting would need such calls too, and were not tried.

**C** is right only with all of these:

1. Open and hold the first folder (the home, or `FAULT_PROXY_HOME`), which may be behind a link. Ask it for its real path, and use only that from then on.
2. Open and hold each folder below it, to read its list, with `FILE_FLAG_OPEN_REPARSE_POINT`. Refuse a link.
3. Make the lock file in `runs`, hold it, and lock it.
4. Only then compare the real path of the open lock file with the expected one. From here on none of the folders is empty, so none can become a link any more.
5. Open and make every file with `FILE_FLAG_OPEN_REPARSE_POINT`, and look at link, number of links and owner through the open file, never by its path.
6. Put a run in place with `MoveFileExW`, which doesn't replace (tried, error 183).

The unsafe calls are for the real path, the number of links, the owner and the move.

## What would be weaker than on Mac and Linux

| Promise | A | B | C |
|---|---|---|---|
| Never through a link, never outside the folder | Not certain, see above | Kept | Kept, if no step is left out. A forgotten one breaks it, and only a test shows that |
| Only for this user | Kept, by the list of rights | The same | The same |
| Never a half run, never one replaced | Kept, by a hard link and not a rename | Kept | Kept |
| Saved means that it survives a power cut | Not certain | Not certain | Not certain |
| A folder moved during the wait is noticed | It can't be moved | Kept | It can't be moved |

**With A and C nobody can rename or remove these folders while a run is saved,** the user included. It is over as soon as the run is saved.

**The power cut:** a folder can be flushed there (tried, it says yes; it has to be opened for writing), but I found no promise by Microsoft that a rename is safe after it. The file itself is flushed before, so a run could be missing afterwards, never half.

**Not tried:** a link that is a file, as making one needs an administrator or Developer Mode here. So step 5 is care, and not something seen to be needed. Neither a network drive, a drive without NTFS, a folder that a cloud program looks after, Windows 10, or a real race between two programs.

## I recommend C, with less of a lead than it seemed

It needs no packages and less unsafe code than B. But its safety lies in six steps in the right order, and B's lies in the calls themselves. The held folders and the lock belong in one type that is the only way to a path in the store, with a test for each step. If that type turns out to be as long as B, B is the better one. The same if a network drive has to work one day: C leans on Windows' sharing rules, which another system may not keep.

## To decide first

- **Whether it is built at all.**
- **Where the runs live.** Without a change it would be `.local\share\zesty\runs` in the user's folder; Windows' own place is `AppData\Local\zesty\runs`.
- **What a save says after the rename: "saved" or "uncertain".** "Uncertain" is what is known, but old runs are only removed after "saved": they would pile up. "Saved" promises more than Microsoft does.
