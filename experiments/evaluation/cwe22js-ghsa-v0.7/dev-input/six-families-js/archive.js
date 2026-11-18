// Synthetic development data for the six-family scan checks (2026-11-18). Never executed.
// Archive extraction (Zip Slip, CWE-22): entry names written without and with a containment check.
const fs = require("fs");
const path = require("path");
const unzipper = require("unzipper");

// Unsafe: the entry's name decides where it is written.
function extractAll(archive, destination) {
  fs.createReadStream(archive)
    .pipe(unzipper.Parse())
    .on("entry", (entry) => {
      entry.pipe(fs.createWriteStream(path.join(destination, entry.path)));
    });
}

// Safe: the resolved target must stay inside the destination folder.
function extractInside(archive, destination) {
  const root = path.resolve(destination);
  fs.createReadStream(archive)
    .pipe(unzipper.Parse())
    .on("entry", (entry) => {
      const target = path.resolve(root, entry.path);
      if (!target.startsWith(root + path.sep)) {
        entry.autodrain();
        return;
      }
      entry.pipe(fs.createWriteStream(target));
    });
}

module.exports = { extractAll, extractInside };
