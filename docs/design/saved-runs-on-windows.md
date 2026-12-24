# Saved runs on Windows: how to open the files

A proposal, nothing built. "Tried" means seen on one Windows 11 (NTFS, a user without administrator rights) with a small program that is not in this repository.

On Mac and Linux `src/runs.rs` opens the folder once and then only works below it (`openat`). So nobody can swap a folder or put a link in the way between a check and its use. Rust's standard library has no such calls for Windows.

## What Windows does by itself

An open folder can be held so that nobody may move or remove it: `share_mode` without `FILE_SHARE_DELETE`, in safe Rust. Tried, with `zesty` and `runs` held:

- Renaming or removing either is refused (error 32), and so is renaming the folder above them (error 5).
- Opened with `FILE_FLAG_OPEN_REPARSE_POINT`, a junction in place of `runs` is seen to be one, and can be refused.
- A folder can't be locked itself. It needs a lock file, as `private::hold` has already.

## Three ways

Lines are estimates for the store alone, without tests. It has about 165 on Mac and Linux.

| | How | New lines | New dependencies |
|---|---|---|---|
| **A. cap-std 4.0.3** | A folder as an object, files opened below it | About 100 | 8 packages in 9 versions, some 26,000 lines, only for Windows |
| **B. `NtCreateFile` ourselves** | As `openat`: a name below an open folder, `OBJ_DONT_REPARSE` against links | About 230, half of them unsafe, in `win/` | None |
| **C. Hold the folders, then use paths** | Open each folder from the home down, held, refuse a link, then Rust's usual calls | About 120, some 15 unsafe, in `win/` | None |

**A** opens files as B does. But it lists, renames and deletes by the folder's path, which it can because it holds folders as C does. It has no lock and no rename that refuses to replace. So it is C with more code from others.

**B** is the closest to Mac and Linux. Tried: opening below a folder that was moved away meanwhile, refusing a junction also in the middle of a name, renaming below the folder without replacing. Microsoft describes `OBJ_DONT_REPARSE` and opening below a folder, but I found no page on the two together. Listing the folder and deleting would need such calls too.

**C** needs two things in `win/`: a move that doesn't replace (`MoveFileExW`; tried, it refuses with error 183) and the number of links of a file, which `id` reads already and drops.

## What would be weaker than on Mac and Linux

| Promise | A | B | C |
|---|---|---|---|
| Never through a link, never outside the folder | Kept | Kept | Kept, as long as every folder is held. One forgotten breaks it, and only a test shows that |
| Only for this user | Kept, by the list of rights | The same | The same |
| Never a half run, never one replaced | Kept, by a hard link and not a rename | Kept | Kept |
| Saved means that it survives a power cut | Not certain | Not certain | Not certain |
| A folder moved during the wait is noticed | It can't be moved | Kept | It can't be moved |

**The power cut:** a folder can be flushed there (tried, it says yes; it has to be opened for writing), but I found no promise by Microsoft that a rename is safe after it. The file itself is flushed before, so a run could be missing afterwards, never half. The page on saved runs would have to say so.

**Not tried:** a network drive, a drive without NTFS, a folder that a cloud program looks after, Windows 10, and a real race between two programs.

## I recommend C

It keeps the same promises as A without its packages, and has far less unsafe code than B. To keep a folder from being forgotten, the held folders belong in one type that is the only way to a path in the store. If a network drive has to work one day, look at B again: C leans on Windows' sharing rules, which another system may not keep.

To decide first: where the runs live. Without a change it would be `.local\share\zesty\runs` in the user's folder; Windows' own place is `AppData\Local\zesty\runs`.
