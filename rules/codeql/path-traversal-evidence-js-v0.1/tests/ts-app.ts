// Suite "main", TypeScript: `dest` gives disk storage with multer's random file names.
import express from 'express';
import multer from 'multer';
import * as path from 'path';
import { promises as fsp } from 'fs';
import * as os from 'os';

const upload = multer({ dest: path.join(os.tmpdir(), 'ts-uploads') });
export const router = express.Router();

router.post('/ts', upload.single('doc'), async (req, res) => {
  const location: string = req.file!.path;
  await fsp.readFile(location); // proven
  await fsp.unlink(location + '.bak'); // proven
  res.end();
});
