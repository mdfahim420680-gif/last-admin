import { env } from '../../config/env.ts';
import { getDatabaseStatus } from '../../database/connection.ts';
import { emitAdminNotification } from '../../services/adminNotification.service.ts';
import {
  querySslCommerzRefundStatus,
  querySslCommerzTransactionByTranId,
} from '../../services/payment.service.ts';
import { releaseReservedInventory } from '../inventory/inventory.routes.ts';
import { handleGatewaySuccess, syncOrderAndTxAfterRefundMutation } from '../payments/payments.routes.ts';
import { OrderModel, PaymentTransactionModel, RefundRecordModel } from './order.model.ts';
import { releaseOrderCouponRedemption } from './orderCoupon.service.ts';

export interface AbandonedOrderSweepResult {
  scanned: number;
  expired: number;
  reconciled: number;
  orderNumbers: string[];
}

export async function expireAbandonedOnlineOrders(
  now: Date = new Date()
): Promise<AbandonedOrderSweepResult> {
  if (!getDatabaseStatus().connected) {
    return { scanned: 0, expired: 0, reconciled: 0, orderNumbers: [] };
  }

  const candidates = await OrderModel.find({
    orderStatus: 'pending',
    paymentMethod: 'sslcommerz',
    paymentStatus: { $in: ['unpaid', 'pending'] },
    paymentExpiresAt: { $lte: now },
  })
    .sort({ paymentExpiresAt: 1 })
    .limit(100)
    .lean();

  const expiredOrderNumbers: string[] = [];
  let reconciledCount = 0;

  for (const candidate of candidates) {
    // Before cancelling an expired online order, reconcile local verified tx or SSLCommerz status
    // so a customer whose IPN was delayed or missed is never unfairly cancelled after paying.
    const latestTx = await PaymentTransactionModel.findOne({ orderId: candidate._id })
      .sort({ createdAt: -1 })
      .lean();

    if (
      latestTx &&
      (latestTx.status === 'verified' ||
        latestTx.status === 'partially_refunded' ||
        latestTx.status === 'refunded') &&
      latestTx.providerValId
    ) {
      const repair = await handleGatewaySuccess(latestTx.transactionRef, latestTx.providerValId, {
        source: 'expiration_sweep_repair',
      });
      if (repair.verified) {
        reconciledCount += 1;
        continue;
      }
    }

    if (latestTx?.transactionRef && env.payment.isGatewayConfigured) {
      const gatewayLookup = await querySslCommerzTransactionByTranId(latestTx.transactionRef);
      if (gatewayLookup.transientError) {
        // Gateway unreachable right now — defer expiration rather than falsely cancelling a potentially paid order
        continue;
      }
      if (gatewayLookup.verified && gatewayLookup.valId) {
        const reconciled = await handleGatewaySuccess(
          latestTx.transactionRef,
          gatewayLookup.valId,
          { source: 'expiration_sweep_gateway_reconcile' }
        );
        if (reconciled.verified) {
          reconciledCount += 1;
          continue;
        }
      }
    }

    const claimed = await OrderModel.findOneAndUpdate(
      {
        _id: candidate._id,
        orderStatus: 'pending',
        paymentMethod: 'sslcommerz',
        paymentStatus: { $in: ['unpaid', 'pending'] },
      },
      {
        $set: {
          orderStatus: 'cancelled',
          fulfillmentStatus: 'cancelled',
          paymentStatus: 'failed',
          cancelledAt: now,
          cancellationReason: 'Online payment session expired before completion',
          paymentExpiresAt: null,
        },
        $push: {
          statusHistory: {
            status: 'cancelled',
            paymentStatus: 'failed',
            fulfillmentStatus: 'cancelled',
            note: 'Auto-cancelled after online payment reservation window expired.',
            actorRole: 'system',
            createdAt: now,
          },
        },
      },
      { new: true }
    );

    if (!claimed) continue;

    await PaymentTransactionModel.updateMany(
      { orderId: claimed._id, status: { $in: ['initiating', 'initiated', 'pending'] } },
      { $set: { status: 'expired', failedReason: 'Payment reservation window expired.' } }
    );

    await releaseReservedInventory({
      items: claimed.items.map(
        (i: { productId: unknown; variantId?: unknown; sku: string; quantity: number }) => ({
          productId: String(i.productId),
          variantId: i.variantId ? String(i.variantId) : null,
          sku: i.sku,
          quantity: i.quantity,
        })
      ),
      reason: `Payment reservation expired for ${claimed.orderNumber}`,
      orderId: claimed._id,
    });

    await releaseOrderCouponRedemption(claimed._id);
    expiredOrderNumbers.push(claimed.orderNumber);
  }

  return {
    scanned: candidates.length,
    expired: expiredOrderNumbers.length,
    reconciled: reconciledCount,
    orderNumbers: expiredOrderNumbers,
  };
}

export async function reconcilePendingGatewayRefunds(): Promise<{ checked: number; updated: number }> {
  if (!getDatabaseStatus().connected || !env.payment.isGatewayConfigured) {
    return { checked: 0, updated: 0 };
  }

  const pendingRefunds = await RefundRecordModel.find({
    refundMode: 'gateway_api',
    status: 'pending',
    refundRefId: { $exists: true, $ne: '' },
  })
    .sort({ updatedAt: 1 })
    .limit(25);

  let updated = 0;
  for (const refund of pendingRefunds) {
    if (!refund.refundRefId) continue;
    const statusResult = await querySslCommerzRefundStatus(refund.refundRefId);
    if (statusResult.transientError) continue;

    if (
      statusResult.status !== refund.status ||
      statusResult.providerStatus !== refund.providerStatus
    ) {
      refund.status = statusResult.status;
      refund.providerStatus = statusResult.providerStatus;
      refund.failureReason = statusResult.errorReason;
      if (statusResult.status === 'processed' && !refund.processedAt) {
        refund.processedAt = new Date();
      }
      await refund.save();
      await syncOrderAndTxAfterRefundMutation(refund.orderId);
      if (refund.status === 'processed' || refund.status === 'failed') {
        void emitAdminNotification({
          type: 'refund_update',
          title: `Refund ${refund.status} · ${refund.orderNumber}`,
          message: `Gateway reconciliation updated refund ${refund.reference} to ${refund.status}.`,
          orderNumber: refund.orderNumber,
          orderId: refund.orderId,
          targetPath: '/admin/payments',
          entityType: 'refund',
          entityId: String(refund._id),
          dedupKey: `refund:${refund._id}:${refund.status}`,
        });
      }
      updated += 1;
    }
  }

  return { checked: pendingRefunds.length, updated };
}
