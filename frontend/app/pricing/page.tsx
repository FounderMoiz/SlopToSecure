import PricingTable from "@/components/PricingTable";

export const metadata = { title: "Pricing" };

export default function PricingPage() {
  return (
    <main className="relative">
      <div className="glow pointer-events-none absolute inset-0" />
      <div className="relative mx-auto max-w-6xl px-5 py-20">
        <div className="text-center">
          <h1 className="text-4xl font-bold tracking-tight text-white sm:text-5xl">Security that fits a startup budget</h1>
          <p className="mx-auto mt-4 max-w-xl text-slate-400">
            Paid plans are opening soon. Join early access and you&apos;ll lock in launch pricing.
          </p>
        </div>
        <div className="mt-14">
          <PricingTable />
        </div>
      </div>
    </main>
  );
}
