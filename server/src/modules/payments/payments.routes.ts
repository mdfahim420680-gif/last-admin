import crypto from 'node:crypto';
import { Router, type Request } from 'express';
import mongoose from 'mongoose';
import { z } from 'zod';
import { escapeRegex } from '../../../../shared/security.ts';
import { env } from '../../config/env.ts';
import { getDatabaseStatus, requireDatabase } from '../../database/connection.ts';
import {
  requireAuth,
  requirePermission,
  type AuthenticatedRequest,
} from '../../middleware/auth.middleware.ts';
import { asyncHandler } from '../../middleware/error.middleware.ts';
import { recordAuditLog } from '../../services/audit.service.ts';
import { emitAdminNotification } from '../../services/adminNotification.service.ts';
import { sendTransactionalEmail } from '../../services/email.service.ts';
import {
  getPaymentGatewayStatus,
  initiateSslCommerzRefund,
  querySslCommerzRefundStatus,
  querySslCommerzTransactionByTranId,
  verifySslCommerzCallback,
  verifySslCommerzIpnSignature,
} from '../../services/payment.service.ts';
import { StoreSettingsModel } from '../cms/cms.model.ts';
import { releaseReservedInventory } from '../inventory/inventory.routes.ts';
import {
  AdminNotificationModel,
  OrderModel,
  PaymentTransactionModel,
  RefundRecordModel,
} from '../orders/order.model.ts';
import { releaseOrderCouponRedemption } from '../orders/orderCoupon.service.ts';

const router = Router();
router.use(requireDatabase);

async function runWithOptionalTransaction<T>(
  fn: (session: mongoose.ClientSession | null) => Promise<T>
): Promise<T> {
  if (!getDatabaseStatus().supportsTransactions || typeof mongoose.startSession !== 'function') {
    return fn(null);
  }
  const session = await mongoose.startSession();
  try {
    let result!: T;
    await session.withTransaction(async () => {
      result = await fn(session);
    });
    return result;
  } finally {
    await session.endSession();
  }
}

export function isAuthorizedSslCommerzIpn(
  body: Record<string, unknown>,
  headers: Record<string, unknown>,
  paymentConfig: {
    webhookSecret: string;
    isGatewayConfigured: boolean;
    storeId: string;
    storePassword: string;
  } = env.payment
): boolean {
  const rawWebhookHeader = headers['x-webhook-secret'];
  const webhookHeader = typeof rawWebhookHeader === 'string' ? rawWebhookHeader : '';
  const secretConfigured = Boolean(paymentConfig.webhookSecret);
  const webhookSecretMatches =
    secretConfigured &&
    webhookHeader.length === paymentConfig.webhookSecret.length &&
    crypto.timingSafeEqual(
      Buffer.from(webhookHeader),
      Buffer.from(paymentConfig.webhookSecret)
    );

  const storeId = typeof body.store_id === 'string' ? body.store_id.trim() : '';
  const signatureValid =
    paymentConfig.isGatewayConfigured &&
    storeId === paymentConfig.storeId &&
    verifySslCommerzIpnSignature(body, paymentConfig.storePassword);

  return webhookSecretMatches || signatureValid;
}

async function resolveCodEnabledFromSettings(): Promise<boolean> {
  const settings = await StoreSettingsModel.findOne({ key: 'primary' })
    .select('paymentMethods')
    .lean();
  const codRow = settings?.paymentMethods?.find(
    (m: { key: string; enabled: boolean }) => m.key === 'cod'
  );
  return codRow ? Boolean(codRow.enabled) : true;
}

router.get(
  '/status',
  asyncHandler(async (_req, res) => {
    const codEnabled = await resolveCodEnabledFromSettings();
    res.json(getPaymentGatewayStatus(codEnabled));
  })
);

async function completeOrderConfirmationForVerifiedTx(params: {
  txOrderId: mongoose.Types.ObjectId;
  tranId: string;
  channel?: string;
  sourceLabel: string;
  session: mongoose.ClientSession | null;
}): Promise<{ repairedOrConfirmed: boolean; conflictCancelledOrder: boolean }> {
  const existingOrder = await OrderModel.findById(
    params.txOrderId,
    'orderStatus paymentStatus totalAmount customerEmail userId orderNumber',
    params.session ? { session: params.session } : undefined
  ).lean();

  if (!existingOrder) {
    return { repairedOrConfirmed: false, conflictCancelledOrder: false };
  }

  if (['paid', 'partially_refunded', 'refund_pending', 'refunded'].includes(existingOrder.paymentStatus)) {
    return { repairedOrConfirmed: false, conflictCancelledOrder: false };
  }

  // If the order was already cancelled (e.g. reservation expired before a delayed IPN),
  // never silently confirm an order whose stock was already released—flag for manual finance review.
  if (existingOrder.orderStatus === 'cancelled') {
    await AdminNotificationModel.create(
      [
        {
          type: 'payment_verified',
          title: `Late Payment Conflict · ${existingOrder.orderNumber}`,
          message: `Gateway verified payment (${params.tranId}) after order was already cancelled/expired. Review stock or issue refund.`,
          orderNumber: existingOrder.orderNumber,
          orderId: existingOrder._id,
          targetPath: '/admin/orders',
          entityType: 'order',
          entityId: String(existingOrder._id),
          dedupKey: `late_payment_conflict:${params.tranId}`,
        },
      ],
      params.session ? { session: params.session } : undefined
    );
    return { repairedOrConfirmed: false, conflictCancelledOrder: true };
  }

  const nextOrderStatus =
    existingOrder.orderStatus === 'pending' || existingOrder.orderStatus === 'payment_failed'
      ? 'confirmed'
      : existingOrder.orderStatus;

  const updatedOrder = await OrderModel.findOneAndUpdate(
    { _id: params.txOrderId, paymentStatus: { $nin: ['paid', 'partially_refunded', 'refund_pending', 'refunded'] } },
    {
      $set: {
        paymentStatus: 'paid',
        orderStatus: nextOrderStatus,
        paymentExpiresAt: null,
      },
      $push: {
        statusHistory: {
          status: nextOrderStatus,
          paymentStatus: 'paid',
          note: `Payment verified via ${params.channel || 'SSLCommerz'} (${params.tranId}) [${params.sourceLabel}]`,
          createdAt: new Date(),
        },
      },
    },
    { new: true, ...(params.session ? { session: params.session } : {}) }
  );

  if (!updatedOrder) {
    return { repairedOrConfirmed: false, conflictCancelledOrder: false };
  }

  await AdminNotificationModel.create(
    [
      {
        type: 'payment_verified',
        title: `Payment Verified · ${updatedOrder.orderNumber}`,
        message: `৳${updatedOrder.totalAmount.toLocaleString()} verified via ${params.channel || 'SSLCommerz'}.`,
        orderNumber: updatedOrder.orderNumber,
        orderId: updatedOrder._id,
        targetPath: '/admin/payments',
        entityType: 'order',
        entityId: String(updatedOrder._id),
        dedupKey: `payment_verified:${params.tranId}`,
      },
    ],
    params.session ? { session: params.session } : undefined
  );

  void sendTransactionalEmail({
    userId: String(updatedOrder.userId),
    email: updatedOrder.customerEmail,
    type: 'payment_status',
    subject: `Payment confirmed for NOVARA Order ${updatedOrder.orderNumber}`,
    html: `<p>Your payment of <strong>৳${updatedOrder.totalAmount.toLocaleString()}</strong> for order <strong>${updatedOrder.orderNumber}</strong> is verified.</p>`,
  });

  return { repairedOrConfirmed: true, conflictCancelledOrder: false };
}

// Idempotent, crash-safe SSLCommerz server-verified IPN & callback handlers
export async function handleGatewaySuccess(
  tranId: string,
  valId: string,
  options: { source?: string; ipnEventKey?: string } = {}
): Promise<{
  found: boolean;
  alreadyProcessed?: boolean;
  repaired?: boolean;
  conflictCancelledOrder?: boolean;
  verified: boolean;
  transientError?: boolean;
  reason?: string;
  orderNumber?: string;
}> {
  if (!tranId) {
    return { found: false, alreadyProcessed: false, verified: false, reason: 'Missing transaction reference.' };
  }

  const tx = await PaymentTransactionModel.findOne({ transactionRef: tranId });
  if (!tx) return { found: false, alreadyProcessed: false, verified: false };

  // Idempotency + split-brain crash recovery:
  // If tx is already verified/refunded, ensure Order was not left unpaid by a crash between writes.
  if (tx.status === 'verified' || tx.status === 'partially_refunded' || tx.status === 'refunded') {
    const repairOutcome = await runWithOptionalTransaction(async (session) => {
      if (options.ipnEventKey) {
        await PaymentTransactionModel.updateOne(
          { _id: tx._id },
          { $addToSet: { processedIpnKeys: options.ipnEventKey } },
          session ? { session } : undefined
        );
      }
      return completeOrderConfirmationForVerifiedTx({
        txOrderId: tx.orderId,
        tranId,
        channel: tx.channel,
        sourceLabel: `${options.source || 'callback'}:crash-recovery`,
        session,
      });
    });

    return {
      found: true,
      alreadyProcessed: !repairOutcome.repairedOrConfirmed,
      repaired: repairOutcome.repairedOrConfirmed,
      conflictCancelledOrder: repairOutcome.conflictCancelledOrder,
      verified: true,
      orderNumber: tx.orderNumber,
    };
  }

  const verification = await verifySslCommerzCallback({
    valId,
    tranId,
    expectedAmount: tx.amount,
  });

  if (!verification.verified) {
    // Non-destructive telemetry note only — NEVER poison tx.status to 'failed' here
    // because unverified redirect or tampered query must not block real IPN verification.
    await PaymentTransactionModel.updateOne(
      { _id: tx._id, status: { $in: ['initiating', 'initiated', 'pending'] } },
      {
        $set: {
          rawPayloadSummary: {
            ...(tx.rawPayloadSummary || {}),
            lastUnverifiedReason: verification.reason,
            lastCheckedAt: new Date().toISOString(),
          },
        },
      }
    );
    return {
      found: true,
      verified: false,
      transientError: verification.transientError,
      reason: verification.reason,
      orderNumber: tx.orderNumber,
    };
  }

  const outcome = await runWithOptionalTransaction(async (session) => {
    const claimedTx = await PaymentTransactionModel.findOneAndUpdate(
      { _id: tx._id, status: { $nin: ['verified', 'partially_refunded', 'refunded', 'verifying'] } },
      {
        $set: {
          status: 'verified',
          providerValId: verification.providerValId,
          bankTranId: verification.bankTranId,
          storeAmount: verification.storeAmount,
          riskLevel: verification.riskLevel,
          channel: verification.channel,
          verifiedBy: options.source || 'callback',
          rawPayloadSummary: verification.rawSummary,
          verifiedAt: new Date(),
        },
        ...(options.ipnEventKey ? { $addToSet: { processedIpnKeys: options.ipnEventKey } } : {}),
      },
      { new: true, ...(session ? { session } : {}) }
    );

    if (!claimedTx) {
      const repair = await completeOrderConfirmationForVerifiedTx({
        txOrderId: tx.orderId,
        tranId,
        channel: tx.channel,
        sourceLabel: `${options.source || 'callback'}:concurrent-repair`,
        session,
      });
      return {
        alreadyProcessed: !repair.repairedOrConfirmed,
        repaired: repair.repairedOrConfirmed,
        conflictCancelledOrder: repair.conflictCancelledOrder,
      };
    }

    const confirm = await completeOrderConfirmationForVerifiedTx({
      txOrderId: claimedTx.orderId,
      tranId,
      channel: verification.channel,
      sourceLabel: options.source || 'callback',
      session,
    });

    if (confirm.conflictCancelledOrder) {
      await PaymentTransactionModel.updateOne(
        { _id: claimedTx._id },
        {
          $set: {
            rawPayloadSummary: {
              ...(verification.rawSummary || {}),
              lateVerificationConflict: true,
            },
          },
        },
        session ? { session } : undefined
      );
    }

    return {
      alreadyProcessed: false,
      repaired: false,
      conflictCancelledOrder: confirm.conflictCancelledOrder,
    };
  });

  if (!outcome.alreadyProcessed) {
    await recordAuditLog({
      actorEmail: 'sslcommerz-gateway',
      actorRole: 'system',
      action: 'PAYMENT_VERIFIED',
      resourceType: 'PaymentTransaction',
      resourceId: String(tx._id),
      details: {
        orderNumber: tx.orderNumber,
        transactionRef: tranId,
        providerValId: verification.providerValId,
        bankTranId: verification.bankTranId,
        amount: verification.amount,
        source: options.source || 'callback',
        conflictCancelledOrder: outcome.conflictCancelledOrder,
      },
    });
  }

  return {
    found: true,
    alreadyProcessed: outcome.alreadyProcessed,
    repaired: outcome.repaired,
    conflictCancelledOrder: outcome.conflictCancelledOrder,
    verified: true,
    orderNumber: tx.orderNumber,
  };
}

export async function handleGatewayFailureOrCancel(
  tranId: string,
  outcome: 'failed' | 'cancelled',
  sourceLabel: string
) {
  const claimedTx = await PaymentTransactionModel.findOneAndUpdate(
    { transactionRef: tranId, status: { $in: ['initiating', 'initiated', 'pending'] } },
    {
      $set: {
        status: outcome,
        failedReason: `Gateway reported ${outcome} via ${sourceLabel}`,
      },
    },
    { new: true }
  );

  if (!claimedTx) {
    const existingTx = await PaymentTransactionModel.findOne({ transactionRef: tranId })
      .select('orderNumber')
      .lean();
    return { found: Boolean(existingTx), orderNumber: existingTx?.orderNumber || '' };
  }

  const claimedOrder = await OrderModel.findOneAndUpdate(
    {
      _id: claimedTx.orderId,
      orderStatus: 'pending',
      paymentStatus: { $nin: ['paid', 'partially_refunded', 'refund_pending', 'refunded'] },
    },
    {
      $set: {
        paymentStatus: 'failed',
        orderStatus: 'payment_failed',
        fulfillmentStatus: 'cancelled',
        paymentExpiresAt: null,
      },
      $push: {
        statusHistory: {
          status: 'payment_failed',
          paymentStatus: 'failed',
          fulfillmentStatus: 'cancelled',
          note: `Payment ${outcome} via ${sourceLabel} (${tranId})`,
          createdAt: new Date(),
        },
      },
    },
    { new: true }
  );

  if (claimedOrder) {
    await releaseReservedInventory({
      items: claimedOrder.items.map(
        (i: { productId: unknown; variantId?: unknown; sku: string; quantity: number }) => ({
          productId: String(i.productId),
          variantId: i.variantId ? String(i.variantId) : null,
          sku: i.sku,
          quantity: i.quantity,
        })
      ),
      reason: `Payment ${outcome} for ${claimedOrder.orderNumber}`,
      orderId: claimedOrder._id,
    });
    await releaseOrderCouponRedemption(claimedOrder._id);

    await recordAuditLog({
      actorEmail: 'sslcommerz-gateway',
      actorRole: 'system',
      action: outcome === 'cancelled' ? 'PAYMENT_CANCELLED' : 'PAYMENT_FAILED',
      resourceType: 'Order',
      resourceId: String(claimedOrder._id),
      details: { orderNumber: claimedOrder.orderNumber, transactionRef: tranId, sourceLabel },
    });

    void emitAdminNotification({
      type: 'payment_failed',
      title: `Payment ${outcome === 'cancelled' ? 'Cancelled' : 'Failed'} · ${claimedOrder.orderNumber}`,
      message: `Online payment (${tranId}) ${outcome} via ${sourceLabel}.`,
      orderNumber: claimedOrder.orderNumber,
      orderId: claimedOrder._id,
      targetPath: '/admin/payments',
      entityType: 'order',
      entityId: String(claimedOrder._id),
      dedupKey: `payment_failed:${tranId}`,
    });
  }

  return { found: true, orderNumber: claimedTx.orderNumber };
}

export async function syncOrderAndTxAfterRefundMutation(orderId: mongoose.Types.ObjectId) {
  const order = await OrderModel.findById(orderId);
  if (!order) return null;

  const allRefunds = await RefundRecordModel.find({ orderId: order._id });
  const processedAmount = allRefunds
    .filter((r) => r.status === 'processed')
    .reduce((sum, r) => sum + Number(r.amount || 0), 0);
  const pendingAmount = allRefunds
    .filter((r) => r.status === 'pending' || r.status === 'submitting')
    .reduce((sum, r) => sum + Number(r.amount || 0), 0);

  order.refundedAmount = processedAmount;
  order.pendingRefundAmount = pendingAmount;

  if (processedAmount >= order.totalAmount) {
    order.paymentStatus = 'refunded';
    order.orderStatus = 'refunded';
    order.fulfillmentStatus = 'returned';
    await PaymentTransactionModel.updateMany(
      { orderId: order._id, status: { $in: ['verified', 'partially_refunded'] } },
      { $set: { status: 'refunded', refundedAmount: processedAmount } }
    );
  } else if (pendingAmount > 0) {
    order.paymentStatus = 'refund_pending';
    order.orderStatus = 'refund_pending';
    await PaymentTransactionModel.updateMany(
      { orderId: order._id, status: { $in: ['verified', 'partially_refunded'] } },
      { $set: { refundedAmount: processedAmount } }
    );
  } else if (processedAmount > 0) {
    order.paymentStatus = 'partially_refunded';
    order.orderStatus = 'partially_refunded';
    await PaymentTransactionModel.updateMany(
      { orderId: order._id, status: { $in: ['verified', 'partially_refunded'] } },
      { $set: { status: 'partially_refunded', refundedAmount: processedAmount } }
    );
  } else if (
    order.paymentStatus === 'refund_pending' ||
    order.paymentStatus === 'partially_refunded' ||
    order.orderStatus === 'refund_pending' ||
    order.orderStatus === 'partially_refunded'
  ) {
    order.paymentStatus = 'paid';
    order.orderStatus = order.deliveredAt ? 'delivered' : 'confirmed';
    await PaymentTransactionModel.updateMany(
      { orderId: order._id, status: { $in: ['partially_refunded', 'refunded'] } },
      { $set: { status: 'verified', refundedAmount: 0 } }
    );
  }

  await order.save();
  return order;
}

function readCallbackPayload(req: Request): Record<string, unknown> {
  const query = (req.query || {}) as Record<string, unknown>;
  const body = (req.body || {}) as Record<string, unknown>;
  return { ...query, ...body };
}

router.post(
  '/sslcommerz/ipn',
  asyncHandler(async (req, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const tranId = String(body.tran_id || '').trim();
    const valId = String(body.val_id || '').trim();
    const status = String(body.status || '').trim().toUpperCase();

    if (!tranId) {
      res.status(400).json({ error: 'Missing tran_id' });
      return;
    }

    // Always verify IPN authenticity BEFORE processing any status (including VALID / VALIDATED)
    if (!isAuthorizedSslCommerzIpn(body, req.headers as Record<string, unknown>)) {
      await recordAuditLog({
        actorEmail: 'untrusted-webhook',
        actorRole: 'anonymous',
        action: 'IPN_VERIFICATION_REJECTED',
        resourceType: 'PaymentTransaction',
        details: { tranId, status, ip: req.ip },
        ipAddress: req.ip,
      });
      res.status(403).json({
        error: 'Invalid payment IPN signature',
        code: 'IPN_VERIFICATION_FAILED',
      });
      return;
    }

    const ipnEventKey = `${status}:${tranId}:${valId}:${String(body.amount || '')}`;

    if (status === 'VALID' || status === 'VALIDATED') {
      const result = await handleGatewaySuccess(tranId, valId, {
        source: 'sslcommerz_ipn',
        ipnEventKey,
      });
      if (!result.verified && result.transientError) {
        res.status(503).json({
          ok: false,
          error: result.reason || 'Gateway validation temporarily unavailable; retry IPN.',
          code: 'GATEWAY_VALIDATOR_TRANSIENT_ERROR',
        });
        return;
      }
      res.json({ ok: true, ...result });
      return;
    }

    if (status === 'FAILED' || status === 'CANCELLED') {
      const outcome = status === 'CANCELLED' ? 'cancelled' : 'failed';
      await handleGatewayFailureOrCancel(tranId, outcome, 'gateway IPN');
    }

    res.json({ ok: true });
  })
);

const handleSuccessRedirect = asyncHandler(async (req, res) => {
  const payload = readCallbackPayload(req);
  const tranId = String(payload.tran_id || '').trim();
  const valId = String(payload.val_id || '').trim();
  const result = await handleGatewaySuccess(tranId, valId, { source: 'sslcommerz_success_redirect' });
  const dest = result.verified
    ? `${env.appUrl}/order-success/${result.orderNumber || ''}?payment=verified`
    : `${env.appUrl}/order-success/${result.orderNumber || ''}?payment=unverified`;
  res.redirect(302, dest);
});

router.post('/sslcommerz/success', handleSuccessRedirect);
router.get('/sslcommerz/success', handleSuccessRedirect);

const handleFailRedirect = asyncHandler(async (req, res) => {
  const body = readCallbackPayload(req);
  const tranId = String(body.tran_id || '').trim();
  let orderNumber = '';
  if (tranId && isAuthorizedSslCommerzIpn(body, req.headers as Record<string, unknown>)) {
    const outcome = await handleGatewayFailureOrCancel(tranId, 'failed', 'gateway fail callback');
    orderNumber = outcome.orderNumber;
  } else if (tranId) {
    const tx = await PaymentTransactionModel.findOne({ transactionRef: tranId })
      .select('orderNumber')
      .lean();
    orderNumber = tx?.orderNumber || '';
  }
  res.redirect(302, `${env.appUrl}/order-success/${orderNumber}?payment=failed`);
});

router.post('/sslcommerz/fail', handleFailRedirect);
router.get('/sslcommerz/fail', handleFailRedirect);

const handleCancelRedirect = asyncHandler(async (req, res) => {
  const body = readCallbackPayload(req);
  const tranId = String(body.tran_id || '').trim();
  let orderNumber = '';
  if (tranId && isAuthorizedSslCommerzIpn(body, req.headers as Record<string, unknown>)) {
    const outcome = await handleGatewayFailureOrCancel(
      tranId,
      'cancelled',
      'gateway cancel callback'
    );
    orderNumber = outcome.orderNumber;
  } else if (tranId) {
    const tx = await PaymentTransactionModel.findOne({ transactionRef: tranId })
      .select('orderNumber')
      .lean();
    orderNumber = tx?.orderNumber || '';
  }
  res.redirect(302, `${env.appUrl}/order-success/${orderNumber}?payment=cancelled`);
});

router.post('/sslcommerz/cancel', handleCancelRedirect);
router.get('/sslcommerz/cancel', handleCancelRedirect);

// ADMIN: Transactions, Reconciliation & Refunds
router.get(
  '/admin/transactions',
  requireAuth,
  requirePermission('payments:read'),
  asyncHandler(async (req, res) => {
    const status = typeof req.query.status === 'string' ? req.query.status.trim() : '';
    const provider = typeof req.query.provider === 'string' ? req.query.provider.trim() : '';
    const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
    const page = Math.max(1, Number(req.query.page || 1));
    const limit = Math.min(100, Math.max(1, Number(req.query.limit || 50)));

    const txFilter: Record<string, unknown> = {};
    if (status) txFilter.status = status;
    if (provider) txFilter.provider = provider;
    if (q) {
      const escaped = escapeRegex(q);
      txFilter.$or = [
        { orderNumber: { $regex: escaped, $options: 'i' } },
        { transactionRef: { $regex: escaped, $options: 'i' } },
        { bankTranId: { $regex: escaped, $options: 'i' } },
        { providerValId: { $regex: escaped, $options: 'i' } },
      ];
    }

    const [transactions, total, refunds, codEnabled] = await Promise.all([
      PaymentTransactionModel.find(txFilter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit),
      PaymentTransactionModel.countDocuments(txFilter),
      RefundRecordModel.find().sort({ createdAt: -1 }).limit(100).populate('processedBy', 'name email'),
      resolveCodEnabledFromSettings(),
    ]);
    res.json({
      transactions,
      total,
      page,
      totalPages: Math.max(1, Math.ceil(total / limit)),
      refunds,
      gatewayStatus: getPaymentGatewayStatus(codEnabled),
    });
  })
);

router.post(
  '/admin/transactions/:id/reconcile',
  requireAuth,
  requirePermission('payments:read'),
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    if (!mongoose.Types.ObjectId.isValid(String(req.params.id))) {
      res.status(400).json({ error: 'Invalid transaction ID.' });
      return;
    }

    const tx = await PaymentTransactionModel.findById(req.params.id);
    if (!tx) {
      res.status(404).json({ error: 'Payment transaction not found.' });
      return;
    }
    if (tx.provider !== 'sslcommerz') {
      res.status(400).json({ error: 'Gateway reconciliation applies only to SSLCommerz transactions.' });
      return;
    }

    const queryResult = await querySslCommerzTransactionByTranId(tx.transactionRef);
    if (queryResult.transientError) {
      res.status(503).json({
        error: queryResult.reason || 'Gateway status check failed temporarily.',
        code: 'GATEWAY_UNREACHABLE',
      });
      return;
    }

    if (queryResult.verified && queryResult.valId) {
      const outcome = await handleGatewaySuccess(tx.transactionRef, queryResult.valId, {
        source: `admin_reconcile:${req.user!.email}`,
      });
      const [updatedTx, updatedOrder] = await Promise.all([
        PaymentTransactionModel.findById(tx._id),
        OrderModel.findById(tx.orderId),
      ]);
      res.json({
        reconciled: true,
        outcome,
        queryResult,
        transaction: updatedTx,
        order: updatedOrder,
      });
      return;
    }

    res.json({
      reconciled: false,
      queryResult,
      transaction: tx,
    });
  })
);

router.post(
  '/admin/refunds',
  requireAuth,
  requirePermission('payments:refund'),
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const schema = z.object({
      orderId: z.string().min(1),
      amount: z.number().min(1),
      method: z.string().trim().min(2).max(60),
      reason: z.string().trim().min(3).max(300),
      manualOverride: z.boolean().optional(),
      offlineChannel: z.string().trim().max(80).optional(),
      offlineReference: z.string().trim().max(120).optional(),
    });
    const parsed = schema.parse(req.body);
    if (!mongoose.Types.ObjectId.isValid(parsed.orderId)) {
      res.status(400).json({ error: 'Invalid order ID.' });
      return;
    }

    const order = await OrderModel.findById(parsed.orderId);
    if (!order) {
      res.status(404).json({ error: 'Order not found' });
      return;
    }

    if (!['paid', 'partially_refunded', 'refund_pending'].includes(order.paymentStatus)) {
      res.status(400).json({ error: 'Only paid or partially refunded orders can be refunded.' });
      return;
    }

    if (parsed.amount > order.totalAmount) {
      res.status(400).json({ error: 'Refund amount cannot exceed order total.' });
      return;
    }

    // Recompute existing committed refunds to seed missing legacy counters safely
    const existingRefunds = await RefundRecordModel.find({
      orderId: order._id,
      status: { $in: ['submitting', 'pending', 'processed'] },
    });
    const alreadyCommitted = existingRefunds.reduce((sum, r) => sum + Number(r.amount || 0), 0);
    if (alreadyCommitted + parsed.amount > order.totalAmount) {
      res.status(409).json({
        error: `Cumulative refund (৳${alreadyCommitted + parsed.amount}) exceeds order total (৳${order.totalAmount}).`,
        code: 'REFUND_EXCEEDS_TOTAL',
      });
      return;
    }

    const tx = await PaymentTransactionModel.findOne({ orderId: order._id }).sort({ createdAt: -1 });
    const useGatewayApi = order.paymentMethod === 'sslcommerz' && !parsed.manualOverride;

    let resolvedBankTranId: string | undefined;
    if (useGatewayApi) {
      resolvedBankTranId =
        tx?.bankTranId ||
        (typeof tx?.rawPayloadSummary?.bank_tran_id === 'string'
          ? tx.rawPayloadSummary.bank_tran_id
          : undefined);

      if (!resolvedBankTranId) {
        res.status(400).json({
          error:
            'SSLCommerz gateway refund requires bank_tran_id from a verified payment transaction. Enable manualOverride for an offline bank/MFS disbursement.',
          code: 'MISSING_BANK_TRAN_ID',
        });
        return;
      }
    }

    // Atomic reservation on OrderModel BEFORE creating RefundRecord or calling SSLCommerz
    const reservedOrder = await OrderModel.findOneAndUpdate(
      {
        _id: order._id,
        paymentStatus: { $in: ['paid', 'partially_refunded', 'refund_pending'] },
        $expr: {
          $lte: [
            {
              $add: [
                { $ifNull: ['$refundedAmount', 0] },
                { $ifNull: ['$pendingRefundAmount', 0] },
                parsed.amount,
              ],
            },
            '$totalAmount',
          ],
        },
      },
      { $inc: { pendingRefundAmount: parsed.amount } },
      { new: true }
    );

    if (!reservedOrder) {
      res.status(409).json({
        error: 'Concurrent refund reservation exceeded remaining refundable balance.',
        code: 'REFUND_CONCURRENT_CONFLICT',
      });
      return;
    }

    const reference = `RF-${order.orderNumber}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    const refundMode: 'gateway_api' | 'manual_offline' = useGatewayApi ? 'gateway_api' : 'manual_offline';

    const refund = await RefundRecordModel.create({
      orderId: order._id,
      orderNumber: order.orderNumber,
      transactionId: tx?._id,
      amount: parsed.amount,
      method: parsed.method,
      refundMode,
      reference,
      bankTranId: resolvedBankTranId,
      status: useGatewayApi ? 'submitting' : 'pending',
      reason: parsed.reason,
      retryCount: 0,
      offlineSettlement: !useGatewayApi && (parsed.offlineChannel || parsed.offlineReference)
        ? {
            channel: parsed.offlineChannel || parsed.method,
            reference: parsed.offlineReference,
          }
        : undefined,
      processedBy: req.user!._id,
      processedAt: null,
    });

    if (useGatewayApi && resolvedBankTranId) {
      const gatewayResult = await initiateSslCommerzRefund({
        bankTranId: resolvedBankTranId,
        refundAmount: parsed.amount,
        refundRemarks: parsed.reason,
        refId: reference,
      });

      refund.status = gatewayResult.status;
      refund.refundRefId = gatewayResult.refundRefId;
      refund.providerStatus = gatewayResult.providerStatus;
      refund.failureReason = gatewayResult.errorReason;
      refund.processedAt = gatewayResult.status === 'processed' ? new Date() : null;
      refund.attempts = [
        {
          attemptNumber: 1,
          refId: reference,
          refundRefId: gatewayResult.refundRefId,
          status: gatewayResult.status,
          providerStatus: gatewayResult.providerStatus,
          errorReason: gatewayResult.errorReason,
          attemptedAt: new Date(),
        },
      ];
      await refund.save();
    }

    const syncedOrder = (await syncOrderAndTxAfterRefundMutation(order._id)) || reservedOrder;
    syncedOrder.statusHistory.push({
      status: syncedOrder.orderStatus,
      paymentStatus: syncedOrder.paymentStatus,
      note:
        refundMode === 'gateway_api'
          ? `SSLCommerz refund ${refund.status} (৳${parsed.amount}): ${parsed.reason}`
          : `Manual offline refund queued as pending (৳${parsed.amount}): ${parsed.reason}`,
      actorId: req.user!._id,
      actorRole: req.user!.role,
      createdAt: new Date(),
    });
    await syncedOrder.save();

    await recordAuditLog({
      actorId: req.user!._id,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: 'PROCESS_REFUND',
      resourceType: 'Order',
      resourceId: String(order._id),
      details: {
        orderNumber: order.orderNumber,
        amount: parsed.amount,
        reason: parsed.reason,
        refundMode,
        status: refund.status,
        refundRefId: refund.refundRefId,
      },
      ipAddress: req.ip,
    });

    if (refund.status === 'processed' || refund.status === 'pending') {
      void sendTransactionalEmail({
        userId: String(order.userId),
        email: order.customerEmail,
        type: 'refund_update',
        subject:
          refund.status === 'processed'
            ? `Refund Processed for Order ${order.orderNumber}`
            : `Refund Initiated for Order ${order.orderNumber}`,
        html:
          refund.status === 'processed'
            ? `<p>A refund of <strong>৳${parsed.amount.toLocaleString()}</strong> has been processed for order <strong>${order.orderNumber}</strong>.</p>`
            : `<p>A refund of <strong>৳${parsed.amount.toLocaleString()}</strong> has been initiated (${refundMode === 'gateway_api' ? 'gateway processing' : 'manual settlement pending'}) for order <strong>${order.orderNumber}</strong>.</p>`,
      });
    }

    void emitAdminNotification({
      type: 'refund_update',
      title: `Refund ${refund.status === 'processed' ? 'Processed' : refund.status === 'failed' ? 'Failed' : 'Initiated'} · ${order.orderNumber}`,
      message: `৳${parsed.amount.toLocaleString()} refund (${refund.reference}) is ${refund.status}.`,
      orderNumber: order.orderNumber,
      orderId: order._id,
      targetPath: '/admin/payments',
      entityType: 'refund',
      entityId: String(refund._id),
      dedupKey: `refund:${refund._id}:${refund.status}`,
    });

    res.status(201).json({ refund, order: syncedOrder });
  })
);

router.patch(
  '/admin/refunds/:id',
  requireAuth,
  requirePermission('payments:refund'),
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    const schema = z.object({
      action: z.enum(['complete', 'reject', 'retry']),
      note: z.string().trim().max(300).optional(),
      offlineChannel: z.string().trim().max(80).optional(),
      offlineReference: z.string().trim().max(120).optional(),
    });
    const parsed = schema.parse(req.body);
    if (!mongoose.Types.ObjectId.isValid(String(req.params.id))) {
      res.status(400).json({ error: 'Invalid refund ID.' });
      return;
    }

    const refund = await RefundRecordModel.findById(req.params.id);
    if (!refund) {
      res.status(404).json({ error: 'Refund record not found' });
      return;
    }

    if (parsed.action === 'retry') {
      if (refund.refundMode !== 'gateway_api' || refund.status !== 'failed' || !refund.bankTranId) {
        res.status(400).json({ error: 'Only failed gateway refunds with bankTranId can be retried.' });
        return;
      }

      // Atomic state claim so two admins cannot retry the same failed refund simultaneously
      const claimedRefund = await RefundRecordModel.findOneAndUpdate(
        { _id: refund._id, refundMode: 'gateway_api', status: 'failed' },
        { $set: { status: 'submitting' } },
        { new: true }
      );
      if (!claimedRefund) {
        res.status(409).json({ error: 'Refund retry is already in progress or state changed.' });
        return;
      }

      // Reserve balance on Order before calling gateway
      const reservedOrder = await OrderModel.findOneAndUpdate(
        {
          _id: refund.orderId,
          $expr: {
            $lte: [
              {
                $add: [
                  { $ifNull: ['$refundedAmount', 0] },
                  { $ifNull: ['$pendingRefundAmount', 0] },
                  refund.amount,
                ],
              },
              '$totalAmount',
            ],
          },
        },
        { $inc: { pendingRefundAmount: refund.amount } },
        { new: true }
      );
      if (!reservedOrder) {
        await RefundRecordModel.updateOne({ _id: refund._id }, { $set: { status: 'failed' } });
        res.status(409).json({ error: 'Order refundable balance is insufficient for retry.' });
        return;
      }

      // Check existing refundRefId on gateway first to avoid duplicate disbursement after prior timeout
      let gatewayResult = claimedRefund.refundRefId
        ? await querySslCommerzRefundStatus(claimedRefund.refundRefId)
        : null;

      let retryRefId = claimedRefund.reference;
      let nextAttemptNumber = (claimedRefund.retryCount || 0) + 1;

      if (!gatewayResult || gatewayResult.status === 'failed') {
        retryRefId = `${claimedRefund.reference}-A${nextAttemptNumber}`;
        gatewayResult = await initiateSslCommerzRefund({
          bankTranId: claimedRefund.bankTranId!,
          refundAmount: claimedRefund.amount,
          refundRemarks: parsed.note || claimedRefund.reason,
          refId: retryRefId,
        });
      }

      claimedRefund.retryCount = nextAttemptNumber;
      claimedRefund.status = gatewayResult.status;
      claimedRefund.refundRefId = gatewayResult.refundRefId || claimedRefund.refundRefId;
      claimedRefund.providerStatus = gatewayResult.providerStatus;
      claimedRefund.failureReason = gatewayResult.errorReason;
      claimedRefund.processedAt = gatewayResult.status === 'processed' ? new Date() : null;
      claimedRefund.attempts = [
        ...(claimedRefund.attempts || []),
        {
          attemptNumber: nextAttemptNumber + 1,
          refId: retryRefId,
          refundRefId: gatewayResult.refundRefId,
          status: gatewayResult.status,
          providerStatus: gatewayResult.providerStatus,
          errorReason: gatewayResult.errorReason,
          attemptedAt: new Date(),
        },
      ];
      await claimedRefund.save();
      refund.set(claimedRefund.toObject());
    } else if (parsed.action === 'complete') {
      if (refund.refundMode === 'gateway_api') {
        res.status(400).json({
          error:
            'Gateway API refunds cannot be marked settled manually. Use Sync Status to confirm settlement with SSLCommerz.',
          code: 'GATEWAY_MANUAL_COMPLETE_FORBIDDEN',
        });
        return;
      }
      if (refund.status !== 'pending') {
        res.status(400).json({ error: 'Only pending manual offline refunds can be marked settled.' });
        return;
      }
      refund.status = 'processed';
      refund.providerStatus = refund.providerStatus || 'MANUAL_SETTLED';
      refund.processedAt = new Date();
      refund.offlineSettlement = {
        channel: parsed.offlineChannel || refund.offlineSettlement?.channel || refund.method,
        reference: parsed.offlineReference || refund.offlineSettlement?.reference,
        note: parsed.note || refund.offlineSettlement?.note,
        settledBy: req.user!._id,
        settledAt: new Date(),
      };
      await refund.save();
    } else if (parsed.action === 'reject') {
      if (refund.status !== 'pending' && refund.status !== 'failed') {
        res.status(400).json({ error: 'Only pending or failed refunds can be rejected.' });
        return;
      }
      refund.status = 'rejected';
      refund.failureReason = parsed.note || 'Rejected by finance administrator';
      await refund.save();
    }

    const syncedOrder = await syncOrderAndTxAfterRefundMutation(refund.orderId);
    if (syncedOrder) {
      syncedOrder.statusHistory.push({
        status: syncedOrder.orderStatus,
        paymentStatus: syncedOrder.paymentStatus,
        note: `Refund ${refund.reference} updated (${parsed.action}) -> ${refund.status}${parsed.note ? `: ${parsed.note}` : ''}`,
        actorId: req.user!._id,
        actorRole: req.user!.role,
        createdAt: new Date(),
      });
      await syncedOrder.save();
    }

    await recordAuditLog({
      actorId: req.user!._id,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: `REFUND_${parsed.action.toUpperCase()}`,
      resourceType: 'RefundRecord',
      resourceId: String(refund._id),
      details: {
        orderNumber: refund.orderNumber,
        status: refund.status,
        note: parsed.note,
        offlineReference: parsed.offlineReference,
      },
      ipAddress: req.ip,
    });

    void emitAdminNotification({
      type: 'refund_update',
      title: `Refund ${refund.status} · ${refund.orderNumber}`,
      message: `Refund ${refund.reference} updated (${parsed.action}) to ${refund.status}.`,
      orderNumber: refund.orderNumber,
      orderId: refund.orderId,
      targetPath: '/admin/payments',
      entityType: 'refund',
      entityId: String(refund._id),
      dedupKey: `refund:${refund._id}:${refund.status}`,
    });

    res.json({ refund, order: syncedOrder });
  })
);

router.post(
  '/admin/refunds/:id/sync',
  requireAuth,
  requirePermission('payments:refund'),
  asyncHandler(async (req: AuthenticatedRequest, res) => {
    if (!mongoose.Types.ObjectId.isValid(String(req.params.id))) {
      res.status(400).json({ error: 'Invalid refund ID.' });
      return;
    }

    const refund = await RefundRecordModel.findById(req.params.id);
    if (!refund) {
      res.status(404).json({ error: 'Refund record not found' });
      return;
    }
    if (refund.refundMode !== 'gateway_api' || !refund.refundRefId) {
      res.status(400).json({ error: 'Only gateway refunds with a refundRefId can be synced.' });
      return;
    }

    const statusResult = await querySslCommerzRefundStatus(refund.refundRefId);
    refund.providerStatus = statusResult.providerStatus;
    refund.status = statusResult.status;
    refund.failureReason = statusResult.errorReason;
    if (statusResult.status === 'processed' && !refund.processedAt) {
      refund.processedAt = new Date();
    }
    await refund.save();

    const syncedOrder = await syncOrderAndTxAfterRefundMutation(refund.orderId);
    await recordAuditLog({
      actorId: req.user!._id,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
      action: 'SYNC_GATEWAY_REFUND',
      resourceType: 'RefundRecord',
      resourceId: String(refund._id),
      details: { orderNumber: refund.orderNumber, status: refund.status, providerStatus: refund.providerStatus },
      ipAddress: req.ip,
    });

    void emitAdminNotification({
      type: 'refund_update',
      title: `Refund Synced (${refund.status}) · ${refund.orderNumber}`,
      message: `Gateway sync updated refund ${refund.reference} to ${refund.status}.`,
      orderNumber: refund.orderNumber,
      orderId: refund.orderId,
      targetPath: '/admin/payments',
      entityType: 'refund',
      entityId: String(refund._id),
      dedupKey: `refund:${refund._id}:${refund.status}`,
    });

    res.json({ refund, order: syncedOrder });
  })
);

export default router;
