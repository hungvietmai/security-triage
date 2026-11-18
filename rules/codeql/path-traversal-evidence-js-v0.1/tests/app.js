// Suite "main": every multer configuration here is proven, so upload locations are leaves.
// A line marked `// proven` holds one path js/path-injection reports and the pack proves; a
// line marked `// kept` holds one it reports and the pack must not prove.
const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = path.join(__dirname, 'uploads');
    cb(null, dir);
  },
  filename: function (req, file, cb) {
    const name = path.parse(file.originalname).name;
    cb(null, `${name}-${Date.now()}.bin`);
  },
});
const upload = multer({ storage, limits: { fileSize: 1024 } });
const random = multer({
  storage: multer.diskStorage({
    destination: path.resolve(process.cwd(), 'data', 'random'),
    filename: (req, file, cb) => cb(null, crypto.randomBytes(16).toString('hex') + path.extname(file.originalname)),
  }),
});
// The file name is a nested concatenation, `(Date.now() + '-') + originalname`, through a variable.
const nested = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => {
      cb(null, 'public');
    },
    filename: (req, file, cb) => {
      const filename = Date.now() + '-' + file.originalname;
      cb(null, filename);
    },
  }),
});
const app = express();

app.post('/one', upload.single('f'), (req, res) => {
  fs.readFileSync(req.file.path); // proven
  const folder = path.dirname(req.file.path);
  const target = path.join(folder, `extracted-${Date.now()}`);
  fs.mkdirSync(target); // proven
  fs.readFileSync(path.join(target, 'manifest.json')); // proven
  fs.unlinkSync(path.join(folder, req.body.name)); // kept
  fs.readFileSync(path.join(folder, req.file.originalname)); // kept
  fs.readFileSync(req.query.p); // kept
  const { path: stored } = req.file;
  fs.statSync(stored); // proven
  res.end();
});

app.post('/two', random.array('files'), (req, res) => {
  req.files.forEach((file) => {
    fs.unlinkSync(file.path); // js/path-injection reports no flow here
  });
  fs.unlinkSync(req.files[0].path); // proven
  const manifest = JSON.parse(fs.readFileSync(req.files[0].path, 'utf8')); // proven
  fs.renameSync(
    req.files[0].path, // proven
    path.join(path.dirname(req.files[0].path), manifest.name) // kept
  );
  res.end();
});

app.post('/three', upload.fields([{ name: 'avatar' }]), (req, res) => {
  fs.unlinkSync(req.files.avatar[0].path); // proven
  fs.unlinkSync(path.join(os.tmpdir(), req.files.avatar[0].filename)); // proven
  res.end();
});

function remove(location) {
  fs.unlinkSync(location); // proven
}

module.exports.clean = function (location) {
  fs.unlinkSync(location); // kept
};

app.post('/four', upload.single('f'), (req, res) => {
  remove(req.file.path);
  module.exports.clean(req.file.path);
  let chosen = req.file.path;
  if (req.query.other) chosen = req.query.other;
  fs.unlinkSync(chosen); // kept
  res.end();
});

app.post('/five', nested.single('cv'), async (req, res) => {
  const filepath = req.file.path;
  await fs.promises.readFile(filepath); // proven
  res.end();
});

module.exports.app = app;
