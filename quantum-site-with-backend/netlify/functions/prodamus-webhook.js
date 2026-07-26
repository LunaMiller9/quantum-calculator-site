// netlify/functions/prodamus-webhook.js
// Принимает webhook от Продамуса (POST, подтверждение оплаты) и запросы на проверку статуса (GET).
// Хранение статусов — через Netlify Blobs, ключ = order_id, значение = "paid" + timestamp.

const crypto = require('crypto');
const { getStore } = require('@netlify/blobs');

const SECRET_KEY = process.env.PRODAMUS_SECRET_KEY;

// Рекурсивная сортировка ключей объекта — так же, как это делает Hmac.php у Продамуса
function sortKeysDeep(obj) {
  if (Array.isArray(obj)) {
    return obj.map(sortKeysDeep);
  }
  if (obj !== null && typeof obj === 'object') {
    const sorted = {};
    Object.keys(obj).sort().forEach(key => {
      sorted[key] = sortKeysDeep(obj[key]);
    });
    return sorted;
  }
  return obj;
}

function verifySignature(bodyObj, signatureHeader, secretKey) {
  if (!signatureHeader || !secretKey) return false;
  const dataForSign = sortKeysDeep(bodyObj);
  const json = JSON.stringify(dataForSign);
  const computed = crypto.createHmac('sha256', secretKey).update(json).digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(computed), Buffer.from(signatureHeader));
  } catch (e) {
    return computed === signatureHeader;
  }
}

exports.handler = async (event) => {
  const store = getStore('prodamus-orders');

  // --- GET: проверка статуса заказа с фронтенда ---
  if (event.httpMethod === 'GET') {
    const orderId = event.queryStringParameters && event.queryStringParameters.order_id;
    if (!orderId) {
      return { statusCode: 400, body: JSON.stringify({ error: 'order_id required' }) };
    }
    const record = await store.get(orderId, { type: 'json' });
    const paid = !!(record && record.status === 'paid');
    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' },
      body: JSON.stringify({ paid }),
    };
  }

  // --- POST: webhook от Продамуса ---
  if (event.httpMethod === 'POST') {
    let bodyObj;
    try {
      const contentType = (event.headers['content-type'] || event.headers['Content-Type'] || '');
      if (contentType.includes('application/json')) {
        bodyObj = JSON.parse(event.body);
      } else {
        bodyObj = Object.fromEntries(new URLSearchParams(event.body));
      }
    } catch (e) {
      return { statusCode: 400, body: 'error: cannot parse body' };
    }

    const signatureHeader = event.headers['sign'] || event.headers['Sign'];
    const isValid = verifySignature(bodyObj, signatureHeader, SECRET_KEY);

    if (!isValid) {
      return { statusCode: 400, body: 'error: signature incorrect' };
    }

    const orderId = bodyObj.order_id || bodyObj.order_num;
    const paymentStatus = bodyObj.payment_status || bodyObj.status;

    if (orderId && (paymentStatus === 'success' || paymentStatus === 'paid' || paymentStatus === undefined)) {
      await store.setJSON(orderId, { status: 'paid', at: Date.now() });
    }

    return { statusCode: 200, body: 'success' };
  }

  return { statusCode: 405, body: 'method not allowed' };
};
