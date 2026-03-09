require('dotenv').config();
var express = require('express');
const { Pool } = require('pg')
var cors = require('cors')
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');

// for self-signed cert of postgres
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

const EVENT_SEPARATOR = "|";

var db_pool = new Pool({
  user: process.env.DB_USER || 'postgres',
  host: process.env.DB_HOST || 'localhost',
  database: process.env.DB_DATABASE || 'postgres',
  password: process.env.DB_PASSWD,
  port: parseInt(process.env.DB_PORT || "5432"),
  max: process.env.DB_MAX_CONNECTIONS || 10, // maximum number of clients!!
  ssl: process.env.DB_SSL == 'true' ? true : false
})
const api_port = parseInt(process.env.API_PORT || "8001")
const api_host = process.env.API_HOST || '127.0.0.1'

const rate_limit_enabled = process.env.RATE_LIMIT_ENABLE || 'false'
const rate_limit_window_ms = process.env.RATE_LIMIT_WINDOW_MS || 15 * 60 * 1000
const rate_limit_max = process.env.RATE_LIMIT_MAX || 100
const bitmap_api_key = (process.env.BITMAP_API_KEY || '').trim()
const db_reader_api_url = process.env.DB_READER_API_URL || 'http://127.0.0.1:11030/'
const safe_confirmations = 2
const default_page_limit = 1000
const max_page_limit = 1000

var app = express();
app.set('trust proxy', parseInt(process.env.API_TRUSTED_PROXY_CNT || "0"))

var corsOptions = {
  origin: '*',
  optionsSuccessStatus: 200 // some legacy browsers (IE11, various SmartTVs) choke on 204
}
app.use([cors(corsOptions)])

if (rate_limit_enabled === 'true') {
  const limiter = rateLimit({
    windowMs: rate_limit_window_ms,
    max: rate_limit_max,
    standardHeaders: true,
    legacyHeaders: false,
  })
  // Apply the delay middleware to all requests.
  app.use(limiter);
}

function api_keys_match(expected_api_key, supplied_api_key) {
  if (!supplied_api_key) return false

  const expected_buffer = Buffer.from(expected_api_key)
  const supplied_buffer = Buffer.from(supplied_api_key)
  if (expected_buffer.length !== supplied_buffer.length) return false

  return crypto.timingSafeEqual(expected_buffer, supplied_buffer)
}

function get_supplied_api_key(request) {
  const header_api_key = request.get('x-api-key')
  if (header_api_key) return header_api_key.trim()

  const auth_header = request.get('authorization')
  if (auth_header && auth_header.startsWith('Bearer ')) {
    return auth_header.slice('Bearer '.length).trim()
  }

  return null
}

app.get('/healthz', (_request, response) => response.send({ ok: true }))

if (bitmap_api_key.length > 0) {
  app.use((request, response, next) => {
    const supplied_api_key = get_supplied_api_key(request)
    if (!api_keys_match(bitmap_api_key, supplied_api_key)) {
      response.status(401).send({ error: 'unauthorized', result: null })
      return
    }

    next()
  })
}

app.get('/v1/bitmap/ip', (request, response) => response.send(request.ip))

async function get_block_height_of_db() {
  let res = await db_pool.query('SELECT max(block_height) as max_block_height FROM bitmap_block_hashes;')
  return res.rows[0].max_block_height
}

async function get_ord_block_height() {
  try {
    const rpc_response = await fetch(db_reader_api_url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getLatestBlockHeight',
      }),
    })

    if (!rpc_response.ok) return null

    const payload = await rpc_response.json()
    return payload.result ?? null
  } catch (_error) {
    return null
  }
}

function get_safe_block_height(current_block_height) {
  if (current_block_height == null) return null
  return Math.max(current_block_height - safe_confirmations, -1)
}

async function get_indexer_version() {
  let res = await db_pool.query('select indexer_version from bitmap_indexer_version;')
  return res.rows[0].indexer_version
}

app.get('/v1/bitmap/block_height', async (_request, response) => {
  let block_height = await get_block_height_of_db()
  response.send(block_height == null ? '' : String(block_height))
})

app.get('/v1/bitmap/status', async (_request, response) => {
  const current_block_height = await get_block_height_of_db()
  const ord_block_height = await get_ord_block_height()
  const safe_block_height = get_safe_block_height(current_block_height)
  const indexer_version = await get_indexer_version()

  response.send({
    error: null,
    result: {
      current_block_height,
      safe_block_height,
      ord_block_height,
      sync_lag: (
        current_block_height == null || ord_block_height == null
          ? null
          : ord_block_height - current_block_height
      ),
      safe_confirmations,
      indexer_version,
    },
  })
})

app.get('/v1/bitmap/list', async (request, response) => {
  const cursor_block_height = parseInt(request.query.cursor_block_height || '0', 10)
  const cursor_bitmap_number = parseInt(request.query.cursor_bitmap_number || '-1', 10)
  const requested_limit = parseInt(request.query.limit || String(default_page_limit), 10)

  if (Number.isNaN(cursor_block_height) || cursor_block_height < 0) {
    response.status(400).send({ error: 'cursor_block_height must be a non-negative integer', result: null })
    return
  }

  if (Number.isNaN(cursor_bitmap_number) || cursor_bitmap_number < -1) {
    response.status(400).send({ error: 'cursor_bitmap_number must be an integer >= -1', result: null })
    return
  }

  if (Number.isNaN(requested_limit) || requested_limit <= 0) {
    response.status(400).send({ error: 'limit must be a positive integer', result: null })
    return
  }

  const limit = Math.min(requested_limit, max_page_limit)
  const current_block_height = await get_block_height_of_db()
  const ord_block_height = await get_ord_block_height()
  const safe_block_height = get_safe_block_height(current_block_height)

  if (safe_block_height == null || cursor_block_height > safe_block_height) {
    response.send({
      error: null,
      result: {
        bitmaps: [],
        safe_block_height,
        current_block_height,
        ord_block_height,
        sync_lag: (
          current_block_height == null || ord_block_height == null
            ? null
            : ord_block_height - current_block_height
        ),
        limit,
        next_cursor: null,
        has_more: false,
      },
    })
    return
  }

  const query = `
    select inscription_id, inscription_number, bitmap_number, block_height
    from bitmaps
    where block_height <= $1
      and (block_height > $2 or (block_height = $2 and bitmap_number > $3))
    order by block_height asc, bitmap_number asc
    limit $4;
  `
  const res = await db_pool.query(query, [safe_block_height, cursor_block_height, cursor_bitmap_number, limit + 1])
  const has_more = res.rows.length > limit
  const page_rows = has_more ? res.rows.slice(0, limit) : res.rows
  const last_row = page_rows.length === 0 ? null : page_rows[page_rows.length - 1]

  response.send({
    error: null,
    result: {
      bitmaps: page_rows.map((row) => ({
        inscription_id: row.inscription_id,
        inscription_number: row.inscription_number,
        bitmap_number: row.bitmap_number,
        block_height: row.block_height,
        safe_block_height,
      })),
      safe_block_height,
      current_block_height,
      ord_block_height,
      sync_lag: (
        current_block_height == null || ord_block_height == null
          ? null
          : ord_block_height - current_block_height
      ),
      limit,
      next_cursor: last_row == null
        ? null
        : {
            cursor_block_height: last_row.block_height,
            cursor_bitmap_number: last_row.bitmap_number,
          },
      has_more,
    },
  })
})

app.get('/v1/bitmap/get_hash_of_all_activity', async (request, response) => {
  let block_height = parseInt(request.query.block_height, 10)
  if (Number.isNaN(block_height)) {
    response.status(400).send({ error: 'block_height is required', result: null })
    return
  }

  let current_block_height = await get_block_height_of_db()
  if (block_height > current_block_height) {
    response.status(400).send({ error: 'block not indexed yet', result: null })
    return
  }

  let query =  `select cumulative_event_hash, block_event_hash
                from bitmap_cumulative_event_hashes
                where block_height = $1;`
  let res = await db_pool.query(query, [block_height])

  let indexer_version = await get_indexer_version()

  response.send({ error: null, result: {
      cumulative_event_hash: res.rows[0].cumulative_event_hash,
      block_event_hash: res.rows[0].block_event_hash,
      indexer_version: indexer_version,
      block_height: block_height
    } 
  })
});

app.get('/v1/bitmap/get_hash_of_all_bitmaps', async (request, response) => {
  let current_block_height = await get_block_height_of_db()
  let query = ` select bitmap_number, inscription_id
                from bitmaps
                order by bitmap_number asc;`
  let params = [current_block_height]

  let res = await db_pool.query(query, params)
  let whole_str = ''
  res.rows.forEach((row) => {
    whole_str += row.bitmap_number + ';' + row.inscription_id + EVENT_SEPARATOR
  })
  whole_str = whole_str.slice(0, -1)
  // get sha256 hash hex of the whole string
  const hash = crypto.createHash('sha256');
  hash.update(whole_str);
  let hash_hex = hash.digest('hex');

  let indexer_version = await get_indexer_version()

  response.send({ error: null, result: {
      current_bitmaps_hash: hash_hex,
      indexer_version: indexer_version,
      block_height: current_block_height
    }
  })
});

app.get('/v1/bitmap/get_inscription_id_of_bitmap', async (request, response) => {
  let bitmap_number = request.query.bitmap_number

  let query = ` select inscription_id
                from bitmaps
                where bitmap_number = $1;`
  let params = [bitmap_number]

  let res = await db_pool.query(query, params)
  if (res.rows.length == 0) {
    response.status(400).send({ error: 'bitmap not found', result: null })
    return
  }
  let inscription_id = res.rows[0].inscription_id

  response.send({ error: null, result: {
      inscription_id: inscription_id,
      bitmap_number: bitmap_number
    }
  })
});

app.listen(api_port, api_host);
