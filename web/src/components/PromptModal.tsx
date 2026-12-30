// Generic form modal (the React port of the console's promptModal()).
import { useState, type FormEvent, type ReactNode } from 'react';

export interface PromptField {
  key: string;
  label: string;
  type?: 'text' | 'number' | 'select' | 'textarea' | 'checkbox';
  value?: string | number | boolean;
  options?: [string, string][];
  required?: boolean;
  placeholder?: string;
  min?: number;
  max?: number;
  step?: number;
  rows?: number;
}
export interface PromptSpec {
  title: string;
  fields: PromptField[];
  submit?: string;
  note?: ReactNode;
}
export type PromptValues = Record<string, string | number | boolean>;

function initial(f: PromptField): string | boolean {
  if (f.type === 'checkbox') return !!f.value;
  return f.value === undefined || f.value === null ? '' : String(f.value);
}

export function PromptModal({ spec, done }: { spec: PromptSpec; done: (v: PromptValues | null) => void }) {
  const [vals, setVals] = useState<Record<string, string | boolean>>(() => Object.fromEntries(spec.fields.map(f => [f.key, initial(f)])));
  const set = (k: string, v: string | boolean) => setVals(s => ({ ...s, [k]: v }));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const out: Record<string, string | number | boolean> = {};
    for (const f of spec.fields) {
      const v = vals[f.key];
      out[f.key] = f.type === 'number' ? Number(v) : f.type === 'checkbox' ? !!v : String(v);
    }
    done(out);
  };
  return (
    <>
      <h3>{spec.title}</h3>
      <form style={{ display: 'grid', gap: '12px' }} onSubmit={submit}>
        {spec.fields.map(f => {
          const id = 'pf-' + f.key.replace(/[^a-z0-9_-]/gi, '_');
          if (f.type === 'checkbox') {
            return (
              <label key={f.key} className="check">
                <input type="checkbox" id={id} checked={!!vals[f.key]} onChange={e => set(f.key, e.target.checked)} /> {f.label}
              </label>
            );
          }
          let el: ReactNode;
          if (f.type === 'select') {
            el = (
              <select id={id} value={String(vals[f.key])} onChange={e => set(f.key, e.target.value)}>
                {(f.options || []).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            );
          } else if (f.type === 'textarea') {
            el = (
              <textarea id={id} maxLength={f.max || 1000} required={f.required} rows={f.rows} placeholder={f.placeholder}
                value={String(vals[f.key])} onChange={e => set(f.key, e.target.value)} />
            );
          } else {
            el = (
              <input id={id} type={f.type || 'text'} min={f.min} max={f.type === 'number' ? f.max : undefined}
                maxLength={f.type !== 'number' && f.max ? f.max : undefined} step={f.step} required={f.required} placeholder={f.placeholder}
                value={String(vals[f.key])} onChange={e => set(f.key, e.target.value)} />
            );
          }
          return <label key={f.key} className="field" htmlFor={id}><span>{f.label}</span>{el}</label>;
        })}
        {spec.note ? <div className="muted small">{spec.note}</div> : null}
        <div className="actions">
          <button className="btn" type="button" onClick={() => done(null)}>Cancel</button>
          <button className="btn btn-primary" type="submit">{spec.submit || 'Submit'}</button>
        </div>
      </form>
    </>
  );
}
