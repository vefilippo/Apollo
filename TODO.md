# TODO

## Releases

- **Rename this fork's releases so they are easy to understand.** Today they are called
  "Apollo 0.4.6 + mic passthrough (mic.7)", tag `v0.4.6-mic.7`. What is confusing:
  - "mic" was the first feature. The builds now also have the speed test, and next file transfer.
  - `0.4.6` is upstream Apollo's version, so it never changes; only the last number says what is newer.
  - Apollo itself reports something else, `0.4.6.a1cc318d`, so an installed build can't be matched to a release.
  - GitHub still marks mic.1 as "Latest", because every later build is a pre-release.

  Idea: a name of its own and a plain version, with upstream's in the description, for example
  "<name> 1.0.0, based on Apollo 0.4.6", and the same version shown in Apollo's web page and log. Mark the
  newest stable one as "Latest". The name is still to be chosen.

  Best done before the release with file transfer. Also update: the installer's file name, `README.md`, old
  release titles (keep their tags, links use them), and Pheme's and opossum.play's texts that name `mic.N`.
